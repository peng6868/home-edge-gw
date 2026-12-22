package main

import (
	"bytes"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type cand struct {
	CC, Server string
	Port       int
	Proto      string
	Speed      int64
	Cfg        string
}

type mirrorItem struct {
	CC         string
	Server     string
	Port       int
	Speed      int64
	LastSeen   string
	ConfigPath string
	Verified   bool
}

type state struct {
	Name, Server string
	Port         int
	Alive        bool
	Delay        int
}

// fetchStats counts, per country, why official-source rows did not become
// candidates. EndpointMismatch = index IP column disagrees with the config
// remote (country/endpoint mismatch proxy); Rejected = undecodable config,
// non-TCP, private/reserved endpoint, disallowed port or invalid PEM.
type fetchStats struct {
	Rows             int
	EndpointMismatch int
	Rejected         int
}

// ccState is the per-country feed-visibility state, persisted across refresh
// rounds in LIST_DIR/feed-state.json (container-local; a restart resets the
// empty-round counters, which only delays hiding a stale country).
type ccState struct {
	EmptyRounds int   `json:"empty_rounds"`
	LastSuccess int64 `json:"last_success_unix"`
	Visible     bool  `json:"visible"`
	Seen        bool  `json:"seen"`
}

type feedState map[string]*ccState

func (fs feedState) get(cc string) *ccState {
	st, ok := fs[cc]
	if !ok {
		st = &ccState{Visible: true}
		fs[cc] = st
	}
	return st
}

func (st *ccState) lastSuccessStr() string {
	if st.LastSuccess == 0 {
		return "never"
	}
	return time.Unix(st.LastSuccess, 0).UTC().Format(time.RFC3339)
}

// updateVisibility applies the feed rule for one refresh round:
//   - kept>0: an existing exit passed Mihomo's tunnel health check
//     (generate_204 through the OpenVPN tunnel) -> visible, success recorded.
//   - added>0 only: new TCP-reachable candidates not yet tunnel-verified ->
//     stay visible provisionally, no success recorded yet.
//   - no usable exit and the existing list is explicitly empty -> hide now.
//   - no usable exit but stale entries remain -> hide after 2 such rounds.
//
// Returns the visibility reason for logging.
func updateVisibility(st *ccState, kept, added, existing int, now int64) string {
	st.Seen = true
	switch {
	case kept > 0:
		st.EmptyRounds = 0
		st.LastSuccess = now
		st.Visible = true
		return "healthy"
	case added > 0:
		st.EmptyRounds = 0
		st.Visible = true
		return "provisional_new_candidates"
	case existing == 0:
		st.EmptyRounds++
		st.Visible = false
		return "explicit_empty"
	default:
		st.EmptyRounds++
		if st.EmptyRounds >= 2 {
			st.Visible = false
			return "two_empty_rounds"
		}
		st.Visible = true
		return "first_empty_round_grace"
	}
}

func loadFeedState() feedState {
	fs := feedState{}
	b, err := os.ReadFile(filepath.Join(dir, "feed-state.json"))
	if err == nil {
		_ = json.Unmarshal(b, &fs)
	}
	return fs
}

func saveFeedState(fs feedState) {
	b, err := json.Marshal(fs)
	if err != nil {
		return
	}
	_ = writeAtomic(filepath.Join(dir, "feed-state.json"), string(b))
}

// publishFeed rewrites the subscription file with only currently-visible
// countries, atomically. It never publishes an empty feed: if every country
// would be hidden (e.g. a whole-round source anomaly), the previous feed is
// kept untouched.
func publishFeed(fs feedState) {
	if domain == "" || uuid == "" {
		log.Printf("feed: DOMAIN/UUID unset, keeping static feed")
		return
	}
	var visible, hidden []string
	for _, cc := range country {
		if fs.get(cc).Visible {
			visible = append(visible, cc)
		} else {
			hidden = append(hidden, cc)
		}
	}
	if len(visible) == 0 {
		log.Printf("feed: all countries would be hidden; keeping previous feed")
		return
	}
	var links []string
	for _, cc := range visible {
		lc := strings.ToLower(cc)
		links = append(links, fmt.Sprintf(
			"vless://%s@%s:443?encryption=none&security=tls&sni=%s&fp=chrome&type=ws&host=%s&path=%%2Fch%%2F%s#%s-Home",
			uuid, domain, domain, domain, lc, cc))
	}
	for _, l := range links {
		if !strings.HasPrefix(l, "vless://") || !strings.Contains(l, "@"+domain+":443") {
			log.Printf("feed: generated link failed sanity check; keeping previous feed")
			return
		}
	}
	content := base64.StdEncoding.EncodeToString([]byte(strings.Join(links, "\n") + "\n"))
	if err := os.MkdirAll(feedDir, 0755); err != nil {
		log.Printf("feed: mkdir failed: %v", err)
		return
	}
	if err := writeAtomic(filepath.Join(feedDir, "list.txt"), content); err != nil {
		log.Printf("feed: write failed, previous feed kept: %v", err)
		return
	}
	log.Printf("feed: published visible=%s hidden=%s", strings.Join(visible, ","), strings.Join(hidden, ","))
}

var (
	src         = env("FEED_SOURCE", "https://www.vpngate.net/api/iphone/")
	mirrorIndex = env("MIRROR_INDEX", "") // third-party mirror is opt-in only; set MIRROR_INDEX+MIRROR_BASE to enable
	mirrorBase  = env("MIRROR_BASE", "")
	dir         = env("LIST_DIR", "/tmp/lists")
	seedDir     = env("SEED_DIR", "/etc/app/seeds")
	ctl         = env("CORE_API", "http://127.0.0.1:19090")
	ctlSecret   = env("CORE_SECRET", "") // must match secret: in core.yaml; set at deploy time
	feedDir     = env("FEED_DIR", "/etc/app/feed")
	domain      = env("DOMAIN", "")
	uuid        = env("UUID", "")
	interval    = envInt("REFRESH_SECONDS", 2700)
	maxN        = envInt("MAX_PER_COUNTRY", 3)
	country     []string
)

// --- security helpers (patched) ---

// allowedPort: volunteer OpenVPN TCP ports are often random high ports, so
// the whitelist is: 443/992/995 plus unprivileged ports >=1024, minus
// well-known service ports a poisoned source could use for scanning/abuse
// (ssh, smtp, docker, redis, databases, etc.).
func allowedPort(port int) bool {
	if port == 443 || port == 992 || port == 995 {
		return true
	}
	if port < 1024 || port > 65535 {
		return false
	}
	switch port {
	case 2375, 2376, 3306, 3389, 5432, 5900, 6379, 9200, 9300, 11211, 27017:
		return false
	}
	return true
}

// isPublicIP rejects private, loopback, link-local, CGNAT, multicast,
// benchmarking, documentation and otherwise reserved IPv4 addresses.
func isPublicIP(s string) bool {
	ip := net.ParseIP(s)
	if ip == nil {
		return false
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return false // IPv4 only; core config has ipv6 disabled
	}
	a, b := int(ip4[0]), int(ip4[1])
	switch {
	case a == 0 || a == 10 || a == 127 || a >= 224:
		return false
	case a == 172 && b >= 16 && b <= 31:
		return false
	case a == 192 && b == 168:
		return false
	case a == 169 && b == 254:
		return false
	case a == 100 && b >= 64 && b <= 127:
		return false
	case a == 192 && b == 0:
		return false
	case a == 198 && (b == 18 || b == 19 || b == 51):
		return false
	case a == 203 && b == 0:
		return false
	}
	return true
}

func validEndpoint(server string, port int) bool {
	return isPublicIP(server) && allowedPort(port)
}

// validPEMBlock checks a <ca>/<cert>/<key> block is a single well-formed PEM
// block of the expected type before it is spliced into YAML.
func validPEMBlock(cfg, tag string) bool {
	body := block(cfg, tag)
	if body == "" || len(body) > 16384 {
		return false
	}
	blk, rest := pem.Decode([]byte(body))
	if blk == nil || len(strings.TrimSpace(string(rest))) != 0 {
		return false
	}
	switch tag {
	case "ca", "cert":
		return blk.Type == "CERTIFICATE"
	case "key":
		return strings.HasSuffix(blk.Type, "PRIVATE KEY")
	}
	return false
}

func validCfg(cfg string) bool {
	return validPEMBlock(cfg, "ca") && validPEMBlock(cfg, "cert") && validPEMBlock(cfg, "key")
}

// safeMirrorPath rejects absolute paths and traversal in mirror-supplied
// config paths; the result must stay under the mirror base.
func safeMirrorPath(p string) (string, bool) {
	p = strings.TrimSpace(p)
	if p == "" || strings.Contains(p, "\\") || strings.Contains(p, "://") {
		return "", false
	}
	clean := filepath.ToSlash(filepath.Clean("/" + p))
	clean = strings.TrimPrefix(clean, "/")
	if clean == "" || clean == "." || strings.HasPrefix(clean, "../") {
		return "", false
	}
	return clean, true
}

func ctlReq(method, path string) (*http.Request, error) {
	req, err := http.NewRequest(method, ctl+path, nil)
	if err != nil {
		return nil, err
	}
	if ctlSecret != "" {
		req.Header.Set("Authorization", "Bearer "+ctlSecret)
	}
	return req, nil
}

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func envInt(k string, d int) int {
	if v := os.Getenv(k); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return d
}

func countries() []string {
	b, err := os.ReadFile(filepath.Join(seedDir, "countries.txt"))
	if err != nil {
		log.Println("countries list missing:", err)
		return nil
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l != "" {
			out = append(out, strings.ToUpper(l))
		}
	}
	return out
}

func parseOvpnMeta(cfg string) (server string, port int, proto string) {
	for _, l := range strings.Split(cfg, "\n") {
		f := strings.Fields(l)
		if len(f) >= 3 && f[0] == "remote" {
			server = f[1]
			port, _ = strconv.Atoi(f[2])
		}
		if len(f) >= 2 && f[0] == "proto" {
			proto = strings.TrimSuffix(strings.TrimSuffix(strings.ToLower(f[1]), "4"), "6")
		}
	}
	if proto == "" {
		proto = "udp"
	}
	return
}

func fetchAPI(want map[string]bool) (map[string][]cand, map[string]*fetchStats, error) {
	cl := &http.Client{Timeout: 60 * time.Second}
	req, _ := http.NewRequest("GET", src, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := cl.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 20<<20))
	if err != nil {
		return nil, nil, err
	}
	s := string(body)
	if i := strings.Index(s, "\n"); i >= 0 && strings.HasPrefix(s, "*") {
		s = s[i+1:]
	}
	rd := csv.NewReader(strings.NewReader(s))
	rd.FieldsPerRecord = -1
	rd.LazyQuotes = true
	rows, err := rd.ReadAll()
	if err != nil {
		return nil, nil, err
	}
	out := map[string][]cand{}
	stats := map[string]*fetchStats{}
	for _, r := range rows {
		if len(r) < 15 || strings.HasPrefix(r[0], "#") || strings.HasPrefix(r[0], "*") {
			continue
		}
		cc := strings.ToUpper(strings.TrimSpace(r[6]))
		if !want[cc] {
			continue
		}
		st := stats[cc]
		if st == nil {
			st = &fetchStats{}
			stats[cc] = st
		}
		st.Rows++
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(r[14]))
		if err != nil {
			st.Rejected++
			continue
		}
		cfg := string(raw)
		srv, port, proto := parseOvpnMeta(cfg)
		if !validEndpoint(srv, port) || proto != "tcp" {
			st.Rejected++
			continue
		}
		// The index IP column must agree with the config's remote, so a
		// tampered row cannot point the exit somewhere else silently.
		if ipCol := strings.TrimSpace(r[1]); ipCol != "" && ipCol != srv {
			st.EndpointMismatch++
			continue
		}
		if !validCfg(cfg) {
			st.Rejected++
			continue
		}
		spd, _ := strconv.ParseInt(strings.TrimSpace(r[4]), 10, 64)
		out[cc] = append(out[cc], cand{CC: cc, Server: srv, Port: port, Proto: proto, Speed: spd, Cfg: cfg})
	}
	return out, stats, nil
}

// Stream-decode pool/servers.json so only target countries' TCP metadata stays in RAM.
func fetchMirrorIndex(want map[string]bool) (map[string][]mirrorItem, error) {
	if mirrorIndex == "" {
		return nil, nil
	}
	cl := &http.Client{Timeout: 60 * time.Second}
	req, _ := http.NewRequest("GET", mirrorIndex, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("mirror status %d", resp.StatusCode)
	}
	dec := json.NewDecoder(io.LimitReader(resp.Body, 32<<20))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, fmt.Errorf("mirror bad root")
	}
	out := map[string][]mirrorItem{}
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, _ := k.(string)
		if key != "servers" {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return nil, err
			}
			continue
		}
		tok, err := dec.Token()
		if err != nil || tok != json.Delim('[') {
			return nil, fmt.Errorf("mirror bad servers array")
		}
		for dec.More() {
			var s struct {
				CC           string `json:"country_code"`
				IP           string `json:"ip"`
				ProbeReason  string `json:"probe_reason"`
				Speed        int64  `json:"speed_bps"`
				LastSeen     string `json:"last_seen_at"`
				ProbeTargets []struct {
					IP   string `json:"ip"`
					Port int    `json:"port"`
				} `json:"probe_targets"`
				Config struct {
					Path string `json:"path"`
				} `json:"config"`
				VPNProbe struct {
					Status string `json:"status"`
				} `json:"vpn_probe"`
			}
			if err := dec.Decode(&s); err != nil {
				return nil, err
			}
			cc := strings.ToUpper(strings.TrimSpace(s.CC))
			if !want[cc] || strings.ToLower(s.ProbeReason) != "tcp" || s.Config.Path == "" || len(s.ProbeTargets) == 0 {
				continue
			}
			srv := s.ProbeTargets[0].IP
			port := s.ProbeTargets[0].Port
			if !validEndpoint(srv, port) {
				continue
			}
			// Index IP and probe target must agree.
			if s.IP != "" && s.IP != srv {
				continue
			}
			cfgPath, okPath := safeMirrorPath(s.Config.Path)
			if !okPath {
				continue
			}
			out[cc] = append(out[cc], mirrorItem{
				CC:         cc,
				Server:     srv,
				Port:       port,
				Speed:      s.Speed,
				LastSeen:   s.LastSeen,
				ConfigPath: cfgPath,
				Verified:   s.VPNProbe.Status == "verified",
			})
		}
		_, _ = dec.Token() // ']'
	}
	for cc := range out {
		sort.Slice(out[cc], func(i, j int) bool {
			if out[cc][i].Verified != out[cc][j].Verified {
				return out[cc][i].Verified
			}
			if out[cc][i].LastSeen != out[cc][j].LastSeen {
				return out[cc][i].LastSeen > out[cc][j].LastSeen
			}
			return out[cc][i].Speed > out[cc][j].Speed
		})
	}
	return out, nil
}

func fetchMirrorConfig(m mirrorItem) (cand, bool) {
	if mirrorBase == "" {
		return cand{}, false
	}
	if _, ok := safeMirrorPath(m.ConfigPath); !ok {
		return cand{}, false
	}
	cl := &http.Client{Timeout: 20 * time.Second}
	url := strings.TrimRight(mirrorBase, "/") + "/" + m.ConfigPath
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := cl.Do(req)
	if err != nil {
		return cand{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return cand{}, false
	}
	var doc struct {
		B64 string `json:"openvpn_config_base64"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return cand{}, false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(doc.B64))
	if err != nil {
		return cand{}, false
	}
	cfg := string(raw)
	srv, port, proto := parseOvpnMeta(cfg)
	if !validEndpoint(srv, port) || proto != "tcp" {
		return cand{}, false
	}
	// Config remote must match the index probe target exactly; otherwise the
	// mirror could substitute a different exit than the one that was probed.
	if srv != m.Server || port != m.Port {
		return cand{}, false
	}
	if !validCfg(cfg) {
		return cand{}, false
	}
	return cand{CC: m.CC, Server: srv, Port: port, Proto: "tcp", Speed: m.Speed, Cfg: cfg}, true
}

func tcpReachable(server string, port int) bool {
	if !validEndpoint(server, port) {
		return false
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(server, strconv.Itoa(port)), 4*time.Second)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func block(cfg, tag string) string {
	a := strings.Index(cfg, "<"+tag+">")
	b := strings.Index(cfg, "</"+tag+">")
	if a < 0 || b < 0 || b < a {
		return ""
	}
	return strings.TrimSpace(cfg[a+len(tag)+2 : b])
}

func indent(s string) string {
	var sb strings.Builder
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if l != "" {
			sb.WriteString("      " + l + "\n")
		}
	}
	return sb.String()
}

func render(c cand, name string) string {
	// Only server/port/proto/ca/cert/key are ever copied out of a volunteer
	// config; script-security/up/down/plugin and friends cannot reach Mihomo.
	var b bytes.Buffer
	fmt.Fprintf(&b, "  - name: %s\n    type: openvpn\n    server: %s\n    port: %d\n    proto: %s\n    cipher: AES-128-CBC\n    auth: SHA1\n", name, c.Server, c.Port, c.Proto)
	for _, t := range []string{"ca", "cert", "key"} {
		fmt.Fprintf(&b, "    %s: |\n%s", t, indent(block(c.Cfg, t)))
	}
	return b.String()
}

func providerState(cc string) []state {
	cl := &http.Client{Timeout: 10 * time.Second}
	req, rerr := ctlReq("GET", "/providers/proxies/"+strings.ToLower(cc))
	if rerr != nil {
		return nil
	}
	resp, err := cl.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	var p struct {
		Proxies []struct {
			Name    string `json:"name"`
			Alive   bool   `json:"alive"`
			History []struct {
				Delay int `json:"delay"`
			} `json:"history"`
		} `json:"proxies"`
	}
	if json.NewDecoder(resp.Body).Decode(&p) != nil {
		return nil
	}
	var out []state
	for _, x := range p.Proxies {
		d := 0
		if n := len(x.History); n > 0 {
			d = x.History[n-1].Delay
		}
		out = append(out, state{Name: x.Name, Alive: x.Alive, Delay: d})
	}
	return out
}

// qualityScore ranks a healthy exit; lower is better. delayMs is Mihomo's
// generate_204 history delay, probeMs is a small-download probe elapsed
// (0 = not probed), speedBps is VPN Gate's self-reported speed (0 = unknown,
// only known for fresh candidates). Missing signals get neutral penalties so
// an unmeasured exit never beats a measured fast one by default.
func qualityScore(delayMs, probeMs int, speedBps int64) float64 {
	score := 0.0
	if delayMs > 0 {
		score += float64(delayMs)
	} else {
		score += 1500
	}
	if probeMs > 0 {
		score += float64(probeMs) * 0.5
	} else {
		score += 750
	}
	if speedBps > 0 {
		// 100 Mbps reported -> ~0 penalty; 1 Mbps -> ~990 penalty.
		mbps := float64(speedBps) / 1e6
		if mbps > 100 {
			mbps = 100
		}
		score += (100 - mbps) * 10
	} else {
		score += 500
	}
	return score
}

// probeCountries get a small-download probe each refresh round. Traffic
// budget: <=4 exits/country x 64KB x 2 countries = <=512KB per 15-min round
// (~49MB/day worst case if the delay endpoint downloads the whole body),
// spread across volunteer exits. Other countries rank by delay history only.
var probeCountries = map[string]bool{"JP": true, "KR": true}

const probeURL = "https://speed.cloudflare.com/__down?bytes=65536"

// probeDelay asks Mihomo to fetch probeURL through one named exit and returns
// the elapsed ms it reports (0 on failure). This is a first-byte/small-body
// elapsed proxy, not a full throughput measurement.
func probeDelay(name string) int {
	cl := &http.Client{Timeout: 12 * time.Second}
	path := "/proxies/" + url.PathEscape(name) + "/delay?url=" + url.QueryEscape(probeURL) + "&timeout=8000"
	req, rerr := ctlReq("GET", path)
	if rerr != nil {
		return 0
	}
	resp, err := cl.Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	var r struct {
		Delay int `json:"delay"`
	}
	if json.NewDecoder(resp.Body).Decode(&r) != nil {
		return 0
	}
	return r.Delay
}

func readList(path string) (map[string]string, []string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil
	}
	m := map[string]string{}
	var order []string
	var cur string
	var buf strings.Builder
	flush := func() {
		if cur != "" {
			m[cur] = buf.String()
			order = append(order, cur)
		}
	}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "  - name: ") {
			flush()
			cur = strings.TrimSpace(strings.TrimPrefix(l, "  - name: "))
			buf.Reset()
		}
		if cur != "" {
			buf.WriteString(l + "\n")
		}
	}
	flush()
	return m, order
}

func serverOf(entry string) string {
	for _, l := range strings.Split(entry, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "server: ") {
			return strings.TrimPrefix(l, "server: ")
		}
	}
	return ""
}

func writeAtomic(path, content string) error {
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(content), 0644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func reload(cc string) error {
	cl := &http.Client{Timeout: 15 * time.Second}
	req, _ := ctlReq("PUT", "/providers/proxies/"+strings.ToLower(cc))
	resp, err := cl.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("status %d %s", resp.StatusCode, string(b))
	}
	return nil
}

func refreshOnce() {
	want := map[string]bool{}
	for _, cc := range country {
		want[cc] = true
	}
	apiByCC, apiStats, err1 := fetchAPI(want)
	if err1 != nil {
		log.Printf("primary source warn: %v", err1)
	}
	mirrorByCC, err2 := fetchMirrorIndex(want)
	if err2 != nil {
		log.Printf("mirror source warn: %v", err2)
	}
	if len(apiByCC) == 0 && len(mirrorByCC) == 0 {
		// Whole-round source anomaly: keep lists and previous feed as-is.
		log.Printf("refresh skipped: all sources failed or empty; feed unchanged")
		return
	}
	fs := loadFeedState()
	now := time.Now().Unix()
	log.Printf("sources ready: api_countries=%d mirror_countries=%d", len(apiByCC), len(mirrorByCC))

	for _, cc := range country {
		path := filepath.Join(dir, strings.ToLower(cc)+".yaml")
		old, order := readList(path)
		st := providerState(cc)
		alive := map[string]bool{}
		delayOf := map[string]int{}
		for _, s := range st {
			delayOf[s.Name] = s.Delay
			if s.Alive {
				alive[s.Name] = true
			}
		}
		var entries []string
		var keptNames []string
		used := map[string]bool{}
		for _, n := range order {
			if alive[n] && len(entries) < maxN {
				entries = append(entries, old[n])
				keptNames = append(keptNames, n)
				used[serverOf(old[n])] = true
			}
		}
		kept := len(entries)
		// Quality re-rank: fallback/url-test picks from list order, so keep
		// the fastest healthy exit first instead of first-seen incumbents.
		// JP/KR also get a small-download probe (see probeCountries budget).
		orderChanged := false
		if kept > 1 {
			type scored struct {
				name, entry string
				delay       int
				probe       int
				score       float64
			}
			var ss []scored
			for i, n := range keptNames {
				probe := 0
				if probeCountries[cc] {
					probe = probeDelay(n)
				}
				ss = append(ss, scored{n, entries[i], delayOf[n], probe, qualityScore(delayOf[n], probe, 0)})
			}
			sort.SliceStable(ss, func(i, j int) bool { return ss[i].score < ss[j].score })
			for i, s := range ss {
				if keptNames[i] != s.name {
					orderChanged = true
				}
				keptNames[i] = s.name
				entries[i] = s.entry
				log.Printf("%s quality rank=%d name=%s delay_ms=%d probe_ms=%d score=%.0f", cc, i+1, s.name, s.delay, s.probe, s.score)
			}
		}
		cst := fs.get(cc)
		healthUnknown := st == nil && len(order) > 0
		candN := len(apiByCC[cc]) + len(mirrorByCC[cc])
		connectFail := 0
		classStr := func() string {
			noCand := 0
			if candN == 0 {
				noCand = 1
			}
			// tunnel_or_auth_fail: existing exits failing Mihomo's tunnel
			// health check. Mihomo's alive flag cannot distinguish auth
			// failure from tunnel/HTTPS failure, so they are merged here.
			tunnelFail := len(order) - kept
			if tunnelFail < 0 {
				tunnelFail = 0
			}
			mismatch, rejected := 0, 0
			if fst := apiStats[cc]; fst != nil {
				mismatch, rejected = fst.EndpointMismatch, fst.Rejected
			}
			return fmt.Sprintf("class{no_candidate=%d connect_fail=%d tunnel_or_auth_fail=%d endpoint_mismatch=%d rejected=%d}",
				noCand, connectFail, tunnelFail, mismatch, rejected)
		}
		applyVis := func(added int) string {
			if healthUnknown {
				return "health_unknown_kept_previous"
			}
			return updateVisibility(cst, kept, added, len(order), now)
		}
		if kept >= maxN && !orderChanged {
			reason := applyVis(0)
			log.Printf("%s: skip reason=full_healthy candidates=%d kept_healthy=%d existing=%d last_success=%s visible=%v vis=%s %s",
				cc, candN, kept, len(order), cst.lastSuccessStr(), cst.Visible, reason, classStr())
			continue
		}
		if kept >= maxN && orderChanged {
			// Full but re-ranked: rewrite list order only, add nobody.
			for i := range entries {
				if !strings.HasSuffix(entries[i], "\n") {
					entries[i] += "\n"
				}
			}
			content := "proxies:\n" + strings.Join(entries, "")
			prev, prevErr := os.ReadFile(path)
			if err := writeAtomic(path, content); err != nil {
				applyVis(0)
				log.Printf("%s: rerank write failed: %v", cc, err)
				continue
			}
			if err := reload(cc); err != nil {
				applyVis(0)
				log.Printf("%s: rerank reload failed, restoring previous list: %v", cc, err)
				if prevErr == nil {
					_ = writeAtomic(path, string(prev))
					_ = reload(cc)
				}
				continue
			}
			reason := applyVis(0)
			log.Printf("%s: reranked kept_healthy=%d candidates=%d last_success=%s visible=%v vis=%s %s",
				cc, kept, candN, cst.lastSuccessStr(), cst.Visible, reason, classStr())
			continue
		}

		added := 0
		if apiList := apiByCC[cc]; len(apiList) > 0 {
			var okList []cand
			var mu sync.Mutex
			var wg sync.WaitGroup
			sem := make(chan struct{}, 12)
			for _, c := range apiList {
				if used[c.Server] {
					continue
				}
				wg.Add(1)
				sem <- struct{}{}
				go func(c cand) {
					defer wg.Done()
					ok := tcpReachable(c.Server, c.Port)
					<-sem
					mu.Lock()
					if ok {
						okList = append(okList, c)
					} else {
						connectFail++
					}
					mu.Unlock()
				}(c)
			}
			wg.Wait()
			sort.Slice(okList, func(i, j int) bool { return okList[i].Speed > okList[j].Speed })
			for _, c := range okList {
				if len(entries) >= maxN {
					break
				}
				if used[c.Server] {
					continue
				}
				entries = append(entries, render(c, fmt.Sprintf("%s-N%d-%s", cc, added+1, c.Server)))
				used[c.Server] = true
				added++
			}
		}

		if len(entries) < maxN {
			mList := mirrorByCC[cc]
			if len(mList) > 24 {
				mList = mList[:24]
			}
			var mReach []mirrorItem
			var mu sync.Mutex
			var wg sync.WaitGroup
			sem := make(chan struct{}, 12)
			for _, m := range mList {
				if used[m.Server] {
					continue
				}
				wg.Add(1)
				sem <- struct{}{}
				go func(m mirrorItem) {
					defer wg.Done()
					ok := tcpReachable(m.Server, m.Port)
					<-sem
					mu.Lock()
					if ok {
						mReach = append(mReach, m)
					} else {
						connectFail++
					}
					mu.Unlock()
				}(m)
			}
			wg.Wait()
			sort.Slice(mReach, func(i, j int) bool {
				if mReach[i].Verified != mReach[j].Verified {
					return mReach[i].Verified
				}
				return mReach[i].LastSeen > mReach[j].LastSeen
			})
			for _, m := range mReach {
				if len(entries) >= maxN {
					break
				}
				if used[m.Server] {
					continue
				}
				c, ok := fetchMirrorConfig(m)
				if !ok {
					continue
				}
				entries = append(entries, render(c, fmt.Sprintf("%s-M%d-%s", cc, added+1, c.Server)))
				used[c.Server] = true
				added++
			}
		}

		if len(entries) == 0 {
			reason := applyVis(0)
			log.Printf("%s: no healthy or reachable entries; keeping existing list (%d) candidates=%d empty_rounds=%d last_success=%s visible=%v vis=%s %s",
				cc, len(order), candN, cst.EmptyRounds, cst.lastSuccessStr(), cst.Visible, reason, classStr())
			continue
		}
		if kept == len(order) && added == 0 && !orderChanged {
			reason := applyVis(0)
			log.Printf("%s: skip reason=all_healthy_no_change candidates=%d kept_healthy=%d existing=%d last_success=%s visible=%v vis=%s %s",
				cc, candN, kept, len(order), cst.lastSuccessStr(), cst.Visible, reason, classStr())
			continue
		}
		for i := range entries {
			if !strings.HasSuffix(entries[i], "\n") {
				entries[i] += "\n"
			}
		}
		content := "proxies:\n" + strings.Join(entries, "")
		prev, prevErr := os.ReadFile(path)
		if err := writeAtomic(path, content); err != nil {
			applyVis(0)
			log.Printf("%s: write failed: %v", cc, err)
			continue
		}
		if err := reload(cc); err != nil {
			applyVis(0)
			log.Printf("%s: reload failed, restoring previous list: %v", cc, err)
			if prevErr == nil {
				_ = writeAtomic(path, string(prev))
				_ = reload(cc)
			}
			continue
		}
		reason := applyVis(added)
		log.Printf("%s: kept_healthy=%d added=%d total=%d candidates=%d last_success=%s visible=%v vis=%s %s",
			cc, kept, added, len(entries), candN, cst.lastSuccessStr(), cst.Visible, reason, classStr())
	}
	saveFeedState(fs)
	publishFeed(fs)
}

func main() {
	log.SetFlags(log.Ltime)
	country = countries()
	os.MkdirAll(dir, 0755)
	for _, cc := range country {
		p := filepath.Join(dir, strings.ToLower(cc)+".yaml")
		if _, err := os.Stat(p); err != nil {
			if b, err := os.ReadFile(filepath.Join(seedDir, strings.ToLower(cc)+".yaml")); err == nil {
				os.WriteFile(p, b, 0644)
			}
		}
	}
	if len(os.Args) > 1 && os.Args[1] == "--once" {
		refreshOnce()
		return
	}
	for i := 0; i < 60; i++ {
		vreq, _ := ctlReq("GET", "/version")
		if resp, err := http.DefaultClient.Do(vreq); err == nil {
			resp.Body.Close()
			break
		}
		time.Sleep(time.Second)
	}
	time.Sleep(time.Duration(envInt("FIRST_REFRESH_DELAY", 300)) * time.Second)
	for {
		refreshOnce()
		time.Sleep(time.Duration(interval) * time.Second)
	}
}
