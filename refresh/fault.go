package main

// Fault isolation for volunteer exits (2026-12-22 incident: url-test picked a
// fake-alive JP exit, AUTH_FAILED + dial timeouts, Fast.com unreachable).
//
// Sensing paths, honestly bounded:
//   - Mihomo dial failures are NOT in the provider API (alive/delay only).
//     They ARE in the controller log stream: GET /logs?level=warning yields
//     JSON lines {"type":"warning","payload":"[TCP] dial HOME-JP src --> dst
//     error: ..."}. Verified locally against core v1.19.33. The payload
//     names the GROUP, not the exit; attribution queries
//     GET /proxies/HOME-XX -> "now" at event time and maps the name to its
//     server via the country list file. A switch between the failure and
//     the query can misattribute; the 30s dedupe + 3-strike rule bounds the
//     damage, and AUTH_FAILED on the group is near-certainly the current
//     exit because fallback only dials through "now".
//   - Probe failures (probeExit, JP/KR) are real dial+download attempts
//     through a named exit: exact attribution, but only once per round.
//   - A single user connection makes Mihomo retry and emit many dial lines,
//     so log timeout events are deduped to at most one per group per 30s:
//     "3 consecutive timeouts" therefore means sustained failure over
//     >=60s of real traffic (or 3 probe rounds), not one retry burst.
//
// Isolation: AUTH_FAILED -> immediate 30-min cooldown. 3 consecutive
// timeout-class failures -> cooldown. Cooled servers are excluded from
// kept incumbents and from new-candidate admission; the log watcher also
// removes an isolated incumbent from the provider list immediately so
// fallback switches exit without waiting for the next refresh round.
// After cooldown the exit is on probation: JP/KR must pass a real probe,
// other countries must pass the tunnel health check (alive), before the
// fault record clears; a probation failure re-enters cooldown.
// State persists in STATE_DIR/fault-state.json keyed by server IP (names
// churn as N1/N2 slots rotate). On Altare the app data folder (/data,
// verified configured for home-edge-gw) is kept across redeploys, so
// cooldowns survive container rebuilds; without it stateDir falls back
// to LIST_DIR and a fresh container forgets cooldowns, mitigated by
// startup probation in refreshOnce (first-round probe failure isolates).
//
// Misattribution guard: before a log-attributed fault is recorded, the
// named exit is confirm-probed (real download via PROBE selector). If
// the probe succeeds, the event is treated as misattributed (group had
// already switched) or already recovered, and nothing is recorded --
// a healthy exit is never isolated on log attribution alone. Probe
// failure confirms the fault with exact attribution. Cost: one 256KB
// probe per deduped fault event (<=1/group/30s), only on failures.

import (
	"bufio"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	cooldownSecs     = 1800 // 30 minutes
	timeoutThreshold = 3
	logDedupeSecs    = 30
	stickyMinMbps    = 2.0  // incumbent probe throughput to qualify for stickiness
	stickyMaxDelayMs = 1500 // incumbent delay ceiling when no probe (non-JP/KR)
)

// stateMu serializes refresh rounds against log-watcher isolation actions
// so list files and fault state never race.
var stateMu sync.Mutex

type faultEntry struct {
	ConsecTimeouts int    `json:"consec_timeouts"`
	CooldownUntil  int64  `json:"cooldown_until_unix"`
	Probation      bool   `json:"probation"`
	LastErr        string `json:"last_err"`
	UpdatedUnix    int64  `json:"updated_unix"`
}

type faultState map[string]*faultEntry // key: server IP

func (fs faultState) get(server string) *faultEntry {
	e, ok := fs[server]
	if !ok {
		e = &faultEntry{}
		fs[server] = e
	}
	return e
}

// status reports whether server is inside cooldown at now, and whether it
// is on probation (cooldown expired, revalidation still owed). Expired
// cooldowns flip to probation lazily here.
func (fs faultState) status(server string, now int64) (cooled, probation bool) {
	e, ok := fs[server]
	if !ok {
		return false, false
	}
	if e.CooldownUntil > now {
		return true, false
	}
	if e.CooldownUntil != 0 && !e.Probation {
		e.Probation = true
		e.CooldownUntil = 0
		e.ConsecTimeouts = 0
	}
	return false, e.Probation
}

func (fs faultState) isolate(server, reason string, now int64) {
	e := fs.get(server)
	e.CooldownUntil = now + cooldownSecs
	e.Probation = false
	e.ConsecTimeouts = 0
	e.LastErr = reason
	e.UpdatedUnix = now
}

// recordAuth: AUTH_FAILED isolates immediately, no strikes needed.
func (fs faultState) recordAuth(server string, now int64) {
	fs.isolate(server, "auth_failed", now)
}

// recordTimeout counts one real dial/probe timeout-class failure and
// reports whether this strike triggered isolation.
func (fs faultState) recordTimeout(server, class string, now int64) (isolated bool) {
	e := fs.get(server)
	if e.CooldownUntil > now {
		return false // already isolated; don't extend on stray events
	}
	if e.Probation {
		// Failed revalidation: straight back into cooldown.
		fs.isolate(server, "probation_failed:"+class, now)
		return true
	}
	e.ConsecTimeouts++
	e.LastErr = class
	e.UpdatedUnix = now
	if e.ConsecTimeouts >= timeoutThreshold {
		fs.isolate(server, "timeouts:"+class, now)
		return true
	}
	return false
}

// recordSuccess clears strikes and probation after a verified-good
// probe or tunnel health check.
func (fs faultState) recordSuccess(server string, now int64) {
	e, ok := fs[server]
	if !ok {
		return
	}
	e.ConsecTimeouts = 0
	e.Probation = false
	e.CooldownUntil = 0
	e.LastErr = ""
	e.UpdatedUnix = now
}

// stateDir resolves where fault/feed state persists: $STATE_DIR, else
// /data (Altare data folder, kept across redeploys) when writable, else
// LIST_DIR (container-local fallback).
var stateDirOverride = ""

func stateDir() string {
	if stateDirOverride != "" {
		return stateDirOverride
	}
	if v := os.Getenv("STATE_DIR"); v != "" {
		return v
	}
	if err := os.MkdirAll("/data", 0755); err == nil {
		probe := filepath.Join("/data", ".state-writable")
		if os.WriteFile(probe, []byte("ok"), 0644) == nil {
			os.Remove(probe)
			return "/data"
		}
	}
	return dir
}

func loadFaultState() faultState {
	fs := faultState{}
	b, err := os.ReadFile(filepath.Join(stateDir(), "fault-state.json"))
	if err == nil {
		_ = json.Unmarshal(b, &fs)
	}
	return fs
}

func saveFaultState(fs faultState) {
	// Prune fully-cleared entries so the file stays small.
	for k, e := range fs {
		if e.ConsecTimeouts == 0 && e.CooldownUntil == 0 && !e.Probation {
			delete(fs, k)
		}
	}
	b, err := json.Marshal(fs)
	if err != nil {
		return
	}
	_ = writeAtomic(filepath.Join(stateDir(), "fault-state.json"), string(b))
}

// --- log-stream watcher ---

var dialErrRe = regexp.MustCompile(`dial (HOME-[A-Z]+) .*error: (.*)$`)

// classifyDialError maps a Mihomo dial error string to a fault class:
// "auth", "timeout", or "" (not isolation-relevant).
func classifyDialError(errStr string) string {
	switch {
	case strings.Contains(errStr, "AUTH_FAILED"):
		return "auth"
	case strings.Contains(errStr, "context deadline exceeded"),
		strings.Contains(errStr, "i/o timeout"),
		strings.Contains(errStr, "handshake timeout"):
		return "timeout"
	}
	return ""
}

// groupNow returns the exit name a HOME group currently dials through.
func groupNow(group string) string {
	cl := &http.Client{Timeout: 5 * time.Second}
	req, err := ctlReq("GET", "/proxies/"+group)
	if err != nil {
		return ""
	}
	resp, err := cl.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	var g struct {
		Now string `json:"now"`
	}
	if json.NewDecoder(resp.Body).Decode(&g) != nil {
		return ""
	}
	return g.Now
}

// removeFromList deletes one server's entry from a country provider list
// and hot-reloads it, so fallback switches exit immediately. It refuses
// to empty the list: with no exits left the group must fail closed
// (empty-fallback: REJECT in core.yaml), never fall through to DIRECT,
// and keeping the last entry preserves the seed for later rounds.
func removeFromList(cc, server string) bool {
	path := filepath.Join(dir, strings.ToLower(cc)+".yaml")
	old, order := readList(path)
	if len(order) <= 1 {
		log.Printf("fault: %s %s isolated but it is the last entry; keeping list (fail-closed, no DIRECT)", cc, server)
		return false
	}
	var entries []string
	removed := false
	for _, n := range order {
		if serverOf(old[n]) == server {
			removed = true
			continue
		}
		e := old[n]
		if !strings.HasSuffix(e, "\n") {
			e += "\n"
		}
		entries = append(entries, e)
	}
	if !removed || len(entries) == 0 {
		return false
	}
	if err := writeAtomic(path, "proxies:\n"+strings.Join(entries, "")); err != nil {
		log.Printf("fault: %s list rewrite failed: %v", cc, err)
		return false
	}
	if err := reload(cc); err != nil {
		log.Printf("fault: %s reload after isolation failed: %v", cc, err)
		return false
	}
	log.Printf("fault: %s exit %s removed from list, fallback switches to next alive", cc, server)
	return true
}

// confirmProbeFn is probeExit in production; tests substitute a fake.
var confirmProbeFn = probeExit

// handleDialFault applies one classified dial fault. Attribution and the
// isolation action run under stateMu. Returns true if isolation fired.
func handleDialFault(group, class string, now int64) bool {
	cc := strings.TrimPrefix(group, "HOME-")
	name := groupNow(group)
	if name == "" || name == "REJECT" || name == "DIRECT" || name == "COMPATIBLE" {
		return false
	}
	stateMu.Lock()
	defer stateMu.Unlock()
	old, _ := readList(filepath.Join(dir, strings.ToLower(cc)+".yaml"))
	server := serverOf(old[name])
	if server == "" {
		log.Printf("fault: %s %s on %s but server unknown; not isolating", cc, class, name)
		return false
	}
	// Misattribution guard: confirm with a real download through the
	// named exit before recording anything. Success means the log
	// event belonged to the previous exit (switch window) or the exit
	// already recovered; either way do not punish it.
	if confirm := confirmProbeFn(name); confirm.Status == probeOK {
		log.Printf("fault: %s %s %s event but confirm probe OK (%.2f Mbps); treating as misattributed/recovered, not recording", cc, server, class, confirm.mbps())
		return false
	} else {
		log.Printf("fault: %s %s %s confirmed by probe failure %s", cc, server, class, confirm.Err)
	}
	fs := loadFaultState()
	isolated := false
	if class == "auth" {
		fs.recordAuth(server, now)
		isolated = true
		log.Printf("fault: %s %s AUTH_FAILED -> immediate isolation, cooldown %ds", cc, server, cooldownSecs)
	} else {
		isolated = fs.recordTimeout(server, "dial_timeout", now)
		e := fs.get(server)
		log.Printf("fault: %s %s dial timeout strikes=%d isolated=%v", cc, server, e.ConsecTimeouts, isolated)
	}
	saveFaultState(fs)
	if isolated {
		removeFromList(cc, server)
	}
	return isolated
}

// watchLogs streams the controller log and feeds dial faults into the
// isolation state machine. Reconnects with backoff; a dropped stream
// only delays sensing, refresh-round probes still apply.
func watchLogs() {
	lastEvent := map[string]int64{} // group+class -> unix, dedupe window
	for {
		func() {
			req, err := ctlReq("GET", "/logs?level=warning")
			if err != nil {
				return
			}
			cl := &http.Client{} // streaming: no total timeout
			resp, err := cl.Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			rd := bufio.NewReader(resp.Body)
			for {
				line, err := rd.ReadBytes('\n')
				if len(line) > 0 {
					var ev struct {
						Type    string `json:"type"`
						Payload string `json:"payload"`
					}
					if json.Unmarshal(line, &ev) == nil {
						if m := dialErrRe.FindStringSubmatch(ev.Payload); m != nil {
							if class := classifyDialError(m[2]); class != "" {
								now := time.Now().Unix()
								key := m[1] + "/" + class
								if now-lastEvent[key] >= logDedupeSecs {
									lastEvent[key] = now
									handleDialFault(m[1], class, now)
								}
							}
						}
					}
				}
				if err != nil {
					if err != io.EOF {
						log.Printf("fault: log stream ended: %v", err)
					}
					return
				}
			}
		}()
		time.Sleep(5 * time.Second)
	}
}

// stickyFirst decides whether the incumbent first exit keeps its place
// despite a challenger scoring better: only when the incumbent is
// verified good (probe OK at >=stickyMinMbps for probe countries, or a
// sane delay elsewhere) and the challenger wins by less than the
// hysteresis margin (25% + 300 points). Prevents exit-IP churn every
// round while still switching away from a clearly worse incumbent.
func stickyFirst(incumbentScore, bestScore float64, incumbentGood bool) bool {
	if !incumbentGood {
		return false
	}
	return incumbentScore <= bestScore*1.25+300
}
