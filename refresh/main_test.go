package main

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestExplicitEmptyHiddenImmediately(t *testing.T) {
	st := &ccState{Visible: true}
	if r := updateVisibility(st, 0, 0, 0, 100); r != "explicit_empty" || st.Visible {
		t.Fatalf("reason=%s visible=%v", r, st.Visible)
	}
}

func TestStaleHiddenAfterTwoRoundsAndRestored(t *testing.T) {
	st := &ccState{Visible: true}
	if r := updateVisibility(st, 0, 0, 1, 100); r != "first_empty_round_grace" || !st.Visible {
		t.Fatalf("round1 reason=%s visible=%v", r, st.Visible)
	}
	if r := updateVisibility(st, 0, 0, 1, 200); r != "two_empty_rounds" || st.Visible {
		t.Fatalf("round2 reason=%s visible=%v", r, st.Visible)
	}
	if r := updateVisibility(st, 2, 0, 1, 300); r != "healthy" || !st.Visible || st.EmptyRounds != 0 || st.LastSuccess != 300 {
		t.Fatalf("restore reason=%s visible=%v empty=%d last=%d", r, st.Visible, st.EmptyRounds, st.LastSuccess)
	}
}

func TestProvisionalNewCandidatesStayVisibleNoSuccess(t *testing.T) {
	st := &ccState{Visible: false, EmptyRounds: 3}
	if r := updateVisibility(st, 0, 2, 0, 100); r != "provisional_new_candidates" || !st.Visible || st.LastSuccess != 0 {
		t.Fatalf("reason=%s visible=%v last=%d", r, st.Visible, st.LastSuccess)
	}
}

func TestPublishFeedHidesAndNeverEmpties(t *testing.T) {
	tmp := t.TempDir()
	oldDir, oldFeed, oldDomain, oldUUID, oldCountry := dir, feedDir, domain, uuid, country
	defer func() { dir, feedDir, domain, uuid, country = oldDir, oldFeed, oldDomain, oldUUID, oldCountry }()
	dir, feedDir = tmp, tmp
	domain, uuid = "example.test", "00000000-0000-4000-8000-000000000000"
	country = []string{"JP", "KR", "AR"}

	fs := feedState{}
	fs.get("JP").Visible = true
	fs.get("KR").Visible = true
	fs.get("AR").Visible = false
	publishFeed(fs)
	b, err := os.ReadFile(filepath.Join(tmp, "list.txt"))
	if err != nil {
		t.Fatal(err)
	}
	plain, _ := base64.StdEncoding.DecodeString(string(b))
	if !strings.Contains(string(plain), "#KR-Home") || strings.Contains(string(plain), "#AR-Home") {
		t.Fatalf("feed content wrong: %s", plain)
	}

	// All hidden -> previous feed kept untouched.
	for _, cc := range country {
		fs.get(cc).Visible = false
	}
	publishFeed(fs)
	b2, _ := os.ReadFile(filepath.Join(tmp, "list.txt"))
	if string(b2) != string(b) {
		t.Fatal("feed was emptied/changed on all-hidden round")
	}
}

func TestFeedStateRoundTrip(t *testing.T) {
	tmp := t.TempDir()
	oldDir, oldState := dir, stateDirOverride
	defer func() { dir, stateDirOverride = oldDir, oldState }()
	dir, stateDirOverride = tmp, tmp
	fs := feedState{}
	updateVisibility(fs.get("UA"), 0, 0, 1, 123)
	saveFeedState(fs)
	got := loadFeedState()
	if got.get("UA").EmptyRounds != 1 || !got.get("UA").Visible {
		t.Fatalf("roundtrip lost state: %+v", got.get("UA"))
	}
}

func okProbe(mbps float64) probeResult {
	// bytes for probeBytes at given Mbps
	secs := float64(probeBytes) * 8 / (mbps * 1e6)
	return probeResult{Status: probeOK, Bytes: probeBytes, Elapsed: time.Duration(secs * float64(time.Second))}
}

func TestQualityScoreOrdering(t *testing.T) {
	fast := qualityScore(200, okProbe(20), 50_000_000)
	slow := qualityScore(900, okProbe(1), 2_000_000)
	unmeasured := qualityScore(0, probeResult{}, 0)
	if !(fast < slow) {
		t.Fatalf("fast %v should beat slow %v", fast, slow)
	}
	if !(fast < unmeasured) {
		t.Fatalf("measured fast %v should beat unmeasured %v", fast, unmeasured)
	}
	if qualityScore(200, probeResult{}, 0) >= qualityScore(900, probeResult{}, 0) {
		t.Fatal("lower delay should score better")
	}
}

// Regression: a failed probe must never beat a slow successful probe
// (old code: failure +750 vs 2000ms success +1000).
func TestQualityScoreFailureNeverAdvantaged(t *testing.T) {
	failed := qualityScore(500, probeResult{Status: probeFailed, Err: "download_timeout"}, 0)
	untested := qualityScore(500, probeResult{Status: probeUntested}, 0)
	slowestOK := qualityScore(500, okProbe(0.1), 0) // ~21s for 256KB, near-worst success
	if !(slowestOK < untested && untested < failed) {
		t.Fatalf("want ok<untested<failed, got ok=%v untested=%v failed=%v", slowestOK, untested, failed)
	}
	// All-failed round: ranking falls back to delay order.
	a := qualityScore(300, probeResult{Status: probeFailed}, 0)
	b := qualityScore(900, probeResult{Status: probeFailed}, 0)
	if a >= b {
		t.Fatal("all-failed: lower delay should rank first")
	}
	// Partial failure: measured exit beats failed one at equal delay.
	if qualityScore(500, okProbe(2), 0) >= failed {
		t.Fatal("partial failure: ok probe should beat failed probe")
	}
}

func TestSpeedOfRoundTrip(t *testing.T) {
	c := cand{Server: "1.2.3.4", Port: 443, Proto: "tcp", Speed: 42_000_000,
		Cfg: "<ca>x</ca><cert>y</cert><key>z</key>"}
	entry := render(c, "JP-N1-1.2.3.4")
	if got := speedOf(entry); got != 42_000_000 {
		t.Fatalf("speedOf=%d", got)
	}
	if got := speedOf("  - name: JP-seed\n    type: openvpn\n"); got != 0 {
		t.Fatalf("seed speedOf=%d want 0", got)
	}
	if qualityScore(500, probeResult{}, 42_000_000) >= qualityScore(500, probeResult{}, 0) {
		t.Fatal("known reported speed should not score worse than unknown")
	}
}

// fakeProbeEnv wires probeExit to local test servers: ctl handles the PROBE
// select PUT, dl acts as the mixed-proxy download endpoint.
func fakeProbeEnv(t *testing.T, selectCode int, dlHandler http.HandlerFunc) {
	t.Helper()
	ctlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "PUT" && r.URL.Path == "/proxies/PROBE" {
			w.WriteHeader(selectCode)
			return
		}
		w.WriteHeader(404)
	}))
	dlSrv := httptest.NewServer(dlHandler)
	oldCtl, oldProxy, oldURL := ctl, probeProxyAddr, probeURLBase
	ctl = ctlSrv.URL
	probeProxyAddr = strings.TrimPrefix(dlSrv.URL, "http://")
	probeURLBase = "http://probe.test/__down"
	t.Cleanup(func() {
		ctl, probeProxyAddr, probeURLBase = oldCtl, oldProxy, oldURL
		ctlSrv.Close()
		dlSrv.Close()
	})
}

func TestProbeExitOKCountsBytes(t *testing.T) {
	fakeProbeEnv(t, 204, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprint(probeBytes))
		w.Write(make([]byte, probeBytes))
	})
	got := probeExit("JP-N1-1.2.3.4")
	if got.Status != probeOK || got.Bytes != probeBytes || got.mbps() <= 0 {
		t.Fatalf("probe=%+v mbps=%v", got, got.mbps())
	}
}

func TestProbeExitSelect404Classified(t *testing.T) {
	fakeProbeEnv(t, 404, func(w http.ResponseWriter, r *http.Request) {})
	got := probeExit("JP-N1-1.2.3.4")
	if got.Status != probeFailed || got.Err != "select_http_404_name_not_found" {
		t.Fatalf("probe=%+v", got)
	}
}

func TestProbeExitShortReadAndHTTPError(t *testing.T) {
	fakeProbeEnv(t, 204, func(w http.ResponseWriter, r *http.Request) {
		w.Write(make([]byte, 1000))
	})
	if got := probeExit("JP-N1-1.2.3.4"); got.Err != "download_short_read" || got.Bytes != 1000 {
		t.Fatalf("short read probe=%+v", got)
	}
	fakeProbeEnv(t, 204, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(503)
	})
	if got := probeExit("JP-N1-1.2.3.4"); got.Err != "download_http_503" {
		t.Fatalf("http error probe=%+v", got)
	}
}

func TestProbeExitDownloadTimeoutClassified(t *testing.T) {
	fakeProbeEnv(t, 204, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(13 * time.Second) // exceeds 12s client timeout
	})
	got := probeExit("JP-N1-1.2.3.4")
	if got.Status != probeFailed || !strings.Contains(got.Err, "timeout") {
		t.Fatalf("timeout probe=%+v", got)
	}
}

// Throttled download: server drips 32KB every 250ms (~1.05 Mbps), so
// 256KB takes ~2s. probeExit must count all bytes and report Mbps close
// to the shaped rate, proving it reads the body and times it honestly.
func TestProbeExitThrottledMbpsAccuracy(t *testing.T) {
	fakeProbeEnv(t, 204, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprint(probeBytes))
		fl, _ := w.(http.Flusher)
		chunk := make([]byte, 32768)
		for sent := 0; sent < probeBytes; sent += len(chunk) {
			w.Write(chunk)
			if fl != nil {
				fl.Flush()
			}
			time.Sleep(250 * time.Millisecond)
		}
	})
	got := probeExit("JP-N1-1.2.3.4")
	if got.Status != probeOK || got.Bytes != probeBytes {
		t.Fatalf("probe=%+v", got)
	}
	// shaped rate = 32768*8/0.25s = 1.048576 Mbps; allow scheduling slack
	if m := got.mbps(); m < 0.7 || m > 1.4 {
		t.Fatalf("mbps=%.3f outside [0.7,1.4] for ~1.05Mbps shaped link (elapsed=%v)", m, got.Elapsed)
	}
	t.Logf("throttled probe: bytes=%d elapsed=%v mbps=%.3f", got.Bytes, got.Elapsed, got.mbps())
}
