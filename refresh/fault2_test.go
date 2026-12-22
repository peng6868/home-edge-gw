package main

import (
	"math"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Misattribution guard: log says AUTH_FAILED for the group, but the exit
// the group now points at passes a real confirm probe (the failure
// belonged to the previous exit in the switch window). Nothing must be
// recorded and the healthy exit must stay in the list.
func TestMisattributionGuardKeepsHealthyExit(t *testing.T) {
	tmp := t.TempDir()
	oldDir, oldCtl, oldConfirm := dir, ctl, confirmProbeFn
	oldState := stateDirOverride
	defer func() { dir, ctl, confirmProbeFn, stateDirOverride = oldDir, oldCtl, oldConfirm, oldState }()
	dir, stateDirOverride = tmp, tmp
	entry := func(name, srv string) string {
		return "  - name: " + name + "\n    type: openvpn\n    server: " + srv + "\n    port: 443\n"
	}
	os.WriteFile(filepath.Join(tmp, "jp.yaml"), []byte("proxies:\n"+
		entry("JP-N1-1.1.1.1", "1.1.1.1")+entry("JP-N2-2.2.2.2", "2.2.2.2")), 0644)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/proxies/HOME-") {
			w.Write([]byte(`{"now":"JP-N1-1.1.1.1"}`))
			return
		}
		w.WriteHeader(204)
	}))
	defer srv.Close()
	ctl = srv.URL

	// Confirm probe succeeds -> misattributed/recovered, no isolation.
	confirmProbeFn = func(name string) probeResult {
		return probeResult{Status: probeOK, Bytes: probeBytes, Elapsed: time.Second}
	}
	if handleDialFault("HOME-JP", "auth", 1000) {
		t.Fatal("healthy exit isolated on misattributed auth event")
	}
	if cooled, _ := loadFaultState().status("1.1.1.1", 1001); cooled {
		t.Fatal("cooldown recorded despite confirm probe OK")
	}
	b, _ := os.ReadFile(filepath.Join(tmp, "jp.yaml"))
	if !strings.Contains(string(b), "1.1.1.1") {
		t.Fatal("healthy exit removed from list")
	}

	// Confirm probe fails -> fault is real, isolation proceeds.
	confirmProbeFn = func(name string) probeResult {
		return probeResult{Status: probeFailed, Err: "download_conn_error"}
	}
	if !handleDialFault("HOME-JP", "auth", 2000) {
		t.Fatal("confirmed auth fault did not isolate")
	}
	if cooled, _ := loadFaultState().status("1.1.1.1", 2001); !cooled {
		t.Fatal("confirmed fault cooldown not persisted")
	}
}

// Cooldown state survives a container rebuild when STATE_DIR points at
// the persistent data folder: a fresh LIST_DIR (new container) with the
// same STATE_DIR still sees the cooldown.
func TestFaultStateSurvivesRebuildViaStateDir(t *testing.T) {
	state := t.TempDir()
	oldDir, oldState := dir, stateDirOverride
	defer func() { dir, stateDirOverride = oldDir, oldState }()
	stateDirOverride = state

	dir = t.TempDir() // container A list dir
	fs := faultState{}
	fs.recordAuth("1.2.3.4", 1000)
	saveFaultState(fs)

	dir = t.TempDir() // container B: fresh lists, same /data
	if cooled, _ := loadFaultState().status("1.2.3.4", 1001); !cooled {
		t.Fatal("cooldown lost across rebuild despite persistent STATE_DIR")
	}
	if _, err := os.Stat(filepath.Join(state, "fault-state.json")); err != nil {
		t.Fatal("fault-state.json not in STATE_DIR:", err)
	}
}

// Probe throughput math: Mbps = bytes*8/elapsed/1e6, only for OK probes.
func TestProbeMbpsMath(t *testing.T) {
	p := probeResult{Status: probeOK, Bytes: 262144, Elapsed: 2 * time.Second}
	want := 262144.0 * 8 / 2 / 1e6 // 1.048576 Mbps
	if math.Abs(p.mbps()-want) > 1e-9 {
		t.Fatalf("mbps=%v want %v", p.mbps(), want)
	}
	if (probeResult{Status: probeFailed, Bytes: 262144, Elapsed: time.Second}).mbps() != 0 {
		t.Fatal("failed probe must report 0 Mbps")
	}
	if (probeResult{Status: probeOK, Bytes: 262144}).mbps() != 0 {
		t.Fatal("zero elapsed must report 0 Mbps")
	}
}

// Stickiness churn simulation: 40 refresh rounds, incumbent and
// challenger scores random-walk around similar means (both healthy).
// With hysteresis the first exit must switch rarely; without it, often.
func TestStickyChurnSimulation(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	inc, chal := 1500.0, 1500.0
	switchesSticky, switchesRaw := 0, 0
	curSticky, curRaw := 0, 0 // 0=incumbent A, 1=challenger B
	for round := 0; round < 40; round++ {
		inc += rng.NormFloat64() * 200
		chal += rng.NormFloat64() * 200
		scores := []float64{inc, chal}
		// raw: always take argmin
		best := 0
		if scores[1] < scores[0] {
			best = 1
		}
		if best != curRaw {
			switchesRaw++
			curRaw = best
		}
		// sticky: current first exit is verified good; challenger must
		// beat the hysteresis margin to displace it
		other := 1 - curSticky
		if scores[other] < scores[curSticky] && !stickyFirst(scores[curSticky], scores[other], true) {
			switchesSticky++
			curSticky = other
		}
	}
	t.Logf("40 rounds: raw switches=%d sticky switches=%d", switchesRaw, switchesSticky)
	if switchesSticky > 3 {
		t.Fatalf("sticky switched %d times in 40 rounds, want <=3", switchesSticky)
	}
	if switchesRaw <= switchesSticky {
		t.Fatalf("raw switches %d should exceed sticky %d", switchesRaw, switchesSticky)
	}
}
