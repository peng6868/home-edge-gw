package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// AUTH_FAILED isolates immediately, no strikes needed.
func TestAuthFailedImmediateIsolation(t *testing.T) {
	fs := faultState{}
	fs.recordAuth("1.2.3.4", 1000)
	cooled, prob := fs.status("1.2.3.4", 1001)
	if !cooled || prob {
		t.Fatalf("cooled=%v probation=%v", cooled, prob)
	}
	if cooled, _ := fs.status("1.2.3.4", 1000+cooldownSecs-1); !cooled {
		t.Fatal("cooldown ended early")
	}
}

// 3 consecutive timeouts isolate; a success resets the strike count.
func TestThreeTimeoutsIsolateAndSuccessResets(t *testing.T) {
	fs := faultState{}
	if fs.recordTimeout("1.2.3.4", "dial_timeout", 100) {
		t.Fatal("isolated on 1st timeout")
	}
	if fs.recordTimeout("1.2.3.4", "dial_timeout", 200) {
		t.Fatal("isolated on 2nd timeout")
	}
	fs.recordSuccess("1.2.3.4", 300)
	if fs.recordTimeout("1.2.3.4", "dial_timeout", 400) ||
		fs.recordTimeout("1.2.3.4", "dial_timeout", 500) {
		t.Fatal("strikes not reset by success")
	}
	if !fs.recordTimeout("1.2.3.4", "dial_timeout", 600) {
		t.Fatal("not isolated on 3rd consecutive timeout")
	}
	if cooled, _ := fs.status("1.2.3.4", 601); !cooled {
		t.Fatal("not cooled after isolation")
	}
	// Stray events during cooldown do not extend it.
	fs.recordTimeout("1.2.3.4", "dial_timeout", 700)
	if cooled, _ := fs.status("1.2.3.4", 600+cooldownSecs+1); cooled {
		t.Fatal("cooldown was extended by stray event")
	}
}

// Cooldown expiry -> probation; probation failure re-isolates at once,
// probation success clears the record.
func TestCooldownProbationCycle(t *testing.T) {
	fs := faultState{}
	fs.recordAuth("1.2.3.4", 0)
	cooled, prob := fs.status("1.2.3.4", cooldownSecs+1)
	if cooled || !prob {
		t.Fatalf("after cooldown cooled=%v probation=%v", cooled, prob)
	}
	if !fs.recordTimeout("1.2.3.4", "probe_download_short_read", cooldownSecs+2) {
		t.Fatal("probation failure did not re-isolate")
	}
	if cooled, _ := fs.status("1.2.3.4", cooldownSecs+3); !cooled {
		t.Fatal("not back in cooldown")
	}
	_, prob = fs.status("1.2.3.4", 2*cooldownSecs+10)
	if !prob {
		t.Fatal("second probation not entered")
	}
	fs.recordSuccess("1.2.3.4", 2*cooldownSecs+11)
	if cooled, prob := fs.status("1.2.3.4", 2*cooldownSecs+12); cooled || prob {
		t.Fatalf("record not cleared cooled=%v probation=%v", cooled, prob)
	}
}

// Fake-alive: generate_204 passes (alive, delay present) but the real
// download fails/short-reads. Probe failure must demote it below a
// verified exit and count toward isolation.
func TestFakeAliveDemotedAndCounted(t *testing.T) {
	fakeAlive := qualityScore(3300, probeResult{Status: probeFailed, Err: "download_short_read"}, 0)
	verified := qualityScore(800, okProbe(5), 0)
	if verified >= fakeAlive {
		t.Fatalf("verified %v should beat fake-alive %v", verified, fakeAlive)
	}
	fs := faultState{}
	for i := 0; i < 2; i++ {
		if fs.recordTimeout("5.6.7.8", "probe_download_short_read", int64(i*900)) {
			t.Fatal("isolated too early")
		}
	}
	if !fs.recordTimeout("5.6.7.8", "probe_download_timeout", 1800) {
		t.Fatal("fake-alive not isolated after 3 probe failures")
	}
}

// All exits isolated: every server cooled, none admitted; core.yaml must
// fail closed (empty-fallback REJECT, MATCH,REJECT, no DIRECT anywhere).
func TestAllIsolatedFailClosedConfig(t *testing.T) {
	fs := faultState{}
	for _, srv := range []string{"1.1.1.1", "2.2.2.2", "3.3.3.3"} {
		fs.recordAuth(srv, 100)
		if cooled, _ := fs.status(srv, 101); !cooled {
			t.Fatalf("%s not cooled", srv)
		}
	}
	b, err := os.ReadFile(filepath.Join("..", "rootfs", "etc", "app", "core.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := string(b)
	if strings.Contains(cfg, "DIRECT") {
		t.Fatal("core.yaml contains DIRECT fallback")
	}
	if !strings.Contains(cfg, "- MATCH,REJECT") {
		t.Fatal("core.yaml missing MATCH,REJECT")
	}
	if n := strings.Count(cfg, "empty-fallback: REJECT"); n != 14 {
		t.Fatalf("empty-fallback REJECT count=%d want 14 (13 HOME + PROBE)", n)
	}
	if strings.Contains(cfg, "type: url-test") {
		t.Fatal("url-test group remains; fallback+ranking must decide")
	}
}

// Log payload parsing/classification against real Mihomo formats
// (locally captured v1.19.33 + 2026-12-22 incident lines).
func TestDialErrorClassification(t *testing.T) {
	cases := []struct{ payload, group, class string }{
		{"[TCP] dial HOME-JP 127.0.0.1:40614 --> example.org:443 error: make OpenVPN handshake: AUTH_FAILED", "HOME-JP", "auth"},
		{"[TCP] dial HOME-JP 127.0.0.1:40614 --> 1.2.3.4:443 error: context deadline exceeded", "HOME-JP", "timeout"},
		{"[TCP] dial HOME-TH 127.0.0.1:1 --> x:443 error: dial tcp: i/o timeout", "HOME-TH", "timeout"},
		{"[TCP] dial HOME-KR 127.0.0.1:1 --> x:443 error: connection refused", "HOME-KR", ""},
	}
	for _, c := range cases {
		m := dialErrRe.FindStringSubmatch(c.payload)
		if m == nil || m[1] != c.group || classifyDialError(m[2]) != c.class {
			t.Fatalf("payload %q -> %v class %q", c.payload, m, classifyDialError(m[2]))
		}
	}
}

// Stickiness: verified-good incumbent survives a marginal challenger,
// yields to a clearly better one, never sticks when unverified/bad.
func TestStickyFirst(t *testing.T) {
	if !stickyFirst(1000, 900, true) {
		t.Fatal("marginal challenger should not displace good incumbent")
	}
	if stickyFirst(3000, 900, true) {
		t.Fatal("clearly better challenger should win")
	}
	if stickyFirst(1000, 900, false) {
		t.Fatal("unverified incumbent must not stick")
	}
}

// removeFromList refuses to empty the list (fail-closed, seed preserved)
// and removes an isolated incumbent when others remain.
func TestRemoveFromListKeepsLast(t *testing.T) {
	tmp := t.TempDir()
	oldDir := dir
	defer func() { dir = oldDir }()
	dir = tmp
	entry := func(name, srv string) string {
		return "  - name: " + name + "\n    type: openvpn\n    server: " + srv + "\n    port: 443\n"
	}
	one := "proxies:\n" + entry("JP-N1-1.1.1.1", "1.1.1.1")
	os.WriteFile(filepath.Join(tmp, "jp.yaml"), []byte(one), 0644)
	if removeFromList("JP", "1.1.1.1") {
		t.Fatal("removed last entry")
	}
	two := "proxies:\n" + entry("JP-N1-1.1.1.1", "1.1.1.1") + entry("JP-N2-2.2.2.2", "2.2.2.2")
	os.WriteFile(filepath.Join(tmp, "jp.yaml"), []byte(two), 0644)
	// reload() will fail (no core API in test) but the file must already
	// exclude the isolated server; removal reports false on reload error.
	_ = removeFromList("JP", "1.1.1.1")
	b, _ := os.ReadFile(filepath.Join(tmp, "jp.yaml"))
	if strings.Contains(string(b), "1.1.1.1") || !strings.Contains(string(b), "2.2.2.2") {
		t.Fatalf("list after removal wrong:\n%s", b)
	}
}

// Fault state persistence round-trip incl. pruning of cleared entries.
func TestFaultStateRoundTrip(t *testing.T) {
	tmp := t.TempDir()
	oldDir, oldState := dir, stateDirOverride
	defer func() { dir, stateDirOverride = oldDir, oldState }()
	dir, stateDirOverride = tmp, tmp
	fs := faultState{}
	fs.recordAuth("1.2.3.4", 100)
	fs.recordTimeout("5.6.7.8", "dial_timeout", 100)
	fs.recordSuccess("9.9.9.9", 100)
	saveFaultState(fs)
	got := loadFaultState()
	if cooled, _ := got.status("1.2.3.4", 101); !cooled {
		t.Fatal("cooldown lost in roundtrip")
	}
	if got.get("5.6.7.8").ConsecTimeouts != 1 {
		t.Fatal("strike count lost in roundtrip")
	}
	if _, ok := got["9.9.9.9"]; ok {
		t.Fatal("cleared entry not pruned")
	}
}

// End-to-end watcher simulation: fake controller streams an AUTH_FAILED
// dial line for HOME-JP; handleDialFault must attribute via group "now",
// isolate the server, persist cooldown, and remove it from the list so
// fallback switches. Three deduped timeout events do the same for KR.
func TestWatcherAuthAndTimeoutIsolationE2E(t *testing.T) {
	tmp := t.TempDir()
	oldDir, oldCtl, oldConfirm := dir, ctl, confirmProbeFn
	oldState := stateDirOverride
	defer func() { dir, ctl, confirmProbeFn, stateDirOverride = oldDir, oldCtl, oldConfirm, oldState }()
	dir, stateDirOverride = tmp, tmp
	confirmProbeFn = func(name string) probeResult {
		return probeResult{Status: probeFailed, Err: "download_conn_error"}
	}
	entry := func(name, srv string) string {
		return "  - name: " + name + "\n    type: openvpn\n    server: " + srv + "\n    port: 443\n"
	}
	os.WriteFile(filepath.Join(tmp, "jp.yaml"), []byte("proxies:\n"+
		entry("JP-N1-1.1.1.1", "1.1.1.1")+entry("JP-N2-2.2.2.2", "2.2.2.2")), 0644)
	os.WriteFile(filepath.Join(tmp, "kr.yaml"), []byte("proxies:\n"+
		entry("KR-N1-3.3.3.3", "3.3.3.3")+entry("KR-N2-4.4.4.4", "4.4.4.4")), 0644)

	nowOf := map[string]string{"HOME-JP": "JP-N1-1.1.1.1", "HOME-KR": "KR-N1-3.3.3.3"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/proxies/HOME-"):
			group := strings.TrimPrefix(r.URL.Path, "/proxies/")
			w.Write([]byte(`{"now":"` + nowOf[group] + `"}`))
		case strings.HasPrefix(r.URL.Path, "/providers/proxies/"):
			w.WriteHeader(204)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	ctl = srv.URL

	// AUTH_FAILED: immediate isolation + list removal.
	if !handleDialFault("HOME-JP", "auth", 1000) {
		t.Fatal("auth fault did not isolate")
	}
	b, _ := os.ReadFile(filepath.Join(tmp, "jp.yaml"))
	if strings.Contains(string(b), "1.1.1.1") || !strings.Contains(string(b), "2.2.2.2") {
		t.Fatalf("jp list after auth isolation wrong:\n%s", b)
	}
	if cooled, _ := loadFaultState().status("1.1.1.1", 1001); !cooled {
		t.Fatal("auth cooldown not persisted")
	}

	// Timeouts: strikes 1-2 keep the exit, strike 3 isolates+removes.
	for i, ts := range []int64{2000, 2100} {
		if handleDialFault("HOME-KR", "timeout", ts) {
			t.Fatalf("isolated on timeout strike %d", i+1)
		}
	}
	if !handleDialFault("HOME-KR", "timeout", 2200) {
		t.Fatal("not isolated on 3rd timeout")
	}
	b, _ = os.ReadFile(filepath.Join(tmp, "kr.yaml"))
	if strings.Contains(string(b), "3.3.3.3") || !strings.Contains(string(b), "4.4.4.4") {
		t.Fatalf("kr list after timeout isolation wrong:\n%s", b)
	}
}
