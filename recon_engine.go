// recon_engine.go - scope-aware recon engine.
// Build: go build -trimpath -ldflags="-s -w" -o recon_engine recon_engine.go
// Run:   ./recon_engine <company> <scope>
// Optional one-cycle test: RECON_ONCE=1 ./recon_engine <company> <scope>
//
// HTTPX data is archived per cycle and merged into a sorted, de-duplicated
// cumulative inventory. Redirect destinations never redefine the in-scope host.

package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"math/rand"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

var (
	rootCtx      context.Context
	rootCancel   context.CancelFunc
	severityRank = map[string]int{"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
	severityIcon = map[string]string{"CRITICAL": "🚨", "HIGH": "🔴", "MEDIUM": "🟠", "LOW": "🟡", "INFO": "✅"}
	reUUID       = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	reHex        = regexp.MustCompile(`\b[0-9a-f]{10,}\b`)
	reHashJS     = regexp.MustCompile(`([A-Za-z0-9_])-[0-9a-f]{8,}(\.js)$`)
	reJSURL      = regexp.MustCompile(`(?i)\.js(\?|$)`)
	reSecret     = regexp.MustCompile(`(?i)(api[_-]?key|secret|token|passw(or)?d|authorization|bearer\s|aws_|private[_-]?key)`)
	reName       = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	cdnNets      []*net.IPNet
	stages       = []string{"Preflight", "Passive sources", "Permutations #1", "DNS resolve #1", "Permutations #2 + DNS #2", "HTTP probing", "IP & ASN", "JavaScript", "Compare & alerts", "Cleanup"}
	toSigs       = []string{"github.io", "herokuapp.com", "herokudns.com", "s3.amazonaws.com", "azurewebsites.net", "cloudapp.net", "trafficmanager.net", "netlify.app", "surge.sh", "readme.io", "ghost.io", "bitbucket.io", "wordpress.com", "zendesk.com", "myshopify.com", "pantheonsite.io", "helpscoutdocs.com", "statuspage.io"}
)

func init() {
	cdnRanges := `173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22`
	for _, c := range strings.Fields(cdnRanges) {
		if _, n, err := net.ParseCIDR(c); err == nil {
			cdnNets = append(cdnNets, n)
		}
	}
}

// ----------------------------------------------------------------------------- helpers
func logf(f string, a ...interface{}) {
	fmt.Printf("%s %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(f, a...))
}
func envInt(k string, d int) int {
	if v, e := strconv.Atoi(os.Getenv(k)); e == nil && v > 0 {
		return v
	}
	return d
}
func sha(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
func orNone(s string) string {
	if s == "" {
		return "None"
	}
	return s
}
func iabs(a int) int {
	if a < 0 {
		return -a
	}
	return a
}
func imax(a, b int) int {
	if a > b {
		return a
	}
	return b
}
func imin(a, b int) int {
	if a < b {
		return a
	}
	return b
}
func isCDN(ip string) bool {
	p := net.ParseIP(ip)
	if p == nil {
		return false
	}
	for _, n := range cdnNets {
		if n.Contains(p) {
			return true
		}
	}
	return false
}

func writeAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
func fileExists(p string) bool { i, e := os.Stat(p); return e == nil && !i.IsDir() }
func readLines(path string) []string {
	f, e := os.Open(path)
	if e != nil {
		return nil
	}
	defer f.Close()
	var out []string
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 1<<20), 8<<20)
	for s.Scan() {
		if x := strings.TrimSpace(s.Text()); x != "" {
			out = append(out, x)
		}
	}
	return out
}
func writeLines(path string, ls []string) {
	_ = writeAtomic(path, []byte(strings.Join(ls, "\n")+func() string {
		if len(ls) > 0 {
			return "\n"
		}
		return ""
	}()))
}
func sortedUnique(in []string) []string {
	m := map[string]struct{}{}
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			m[s] = struct{}{}
		}
	}
	out := make([]string, 0, len(m))
	for s := range m {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
func keys(m map[string]struct{}) []string {
	o := make([]string, 0, len(m))
	for k := range m {
		o = append(o, k)
	}
	sort.Strings(o)
	return o
}
func readSet(path string) map[string]struct{} {
	m := map[string]struct{}{}
	for _, l := range readLines(path) {
		m[l] = struct{}{}
	}
	return m
}
func writeSet(path string, m map[string]struct{}) { writeLines(path, keys(m)) }
func gzWrite(path string, b []byte) {
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	_, _ = w.Write(b)
	_ = w.Close()
	_ = writeAtomic(path, z.Bytes())
}
func gzRead(path string) []byte {
	f, e := os.Open(path)
	if e != nil {
		return nil
	}
	defer f.Close()
	z, e := gzip.NewReader(f)
	if e != nil {
		return nil
	}
	defer z.Close()
	b, _ := io.ReadAll(io.LimitReader(z, 8<<20))
	return b
}
func freeMB(path string) uint64 {
	var s syscall.Statfs_t
	if syscall.Statfs(path, &s) != nil {
		return 1 << 20
	}
	return uint64(s.Bavail) * uint64(s.Bsize) >> 20
}

func pruneOldest(dir string, max int64) {
	type fi struct {
		p string
		m time.Time
		s int64
	}
	var fs []fi
	var total int64
	_ = filepath.Walk(dir, func(p string, i os.FileInfo, e error) error {
		if e == nil && !i.IsDir() {
			fs = append(fs, fi{p, i.ModTime(), i.Size()})
			total += i.Size()
		}
		return nil
	})
	sort.Slice(fs, func(a, b int) bool { return fs[a].m.Before(fs[b].m) })
	for _, f := range fs {
		if total <= max {
			break
		}
		_ = os.Remove(f.p)
		total -= f.s
	}
}

func httpGet(u string, timeout time.Duration, limit int64) ([]byte, error) {
	ctx, cancel := context.WithTimeout(rootCtx, timeout)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, "GET", u, nil)
	if e != nil {
		return nil, e
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, e := (&http.Client{Timeout: timeout}).Do(req)
	if e != nil {
		return nil, e
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("http %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, limit))
}
func ensureFile(path, u string, maxAge time.Duration) error {
	if i, e := os.Stat(path); e == nil && i.Size() > 0 && time.Since(i.ModTime()) < maxAge {
		return nil
	}
	b, e := httpGet(u, 60*time.Second, 64<<20)
	if e == nil && len(b) > 0 {
		return writeAtomic(path, b)
	}
	if i, x := os.Stat(path); x == nil && i.Size() > 0 {
		return nil
	}
	return fmt.Errorf("download failed: %s", u)
}

type Reservoir struct {
	cap, n int
	items  []string
}

func (r *Reservoir) Add(s string) {
	r.n++
	if len(r.items) < r.cap {
		r.items = append(r.items, s)
	} else if r.cap > 0 {
		if j := rand.Intn(r.n); j < r.cap {
			r.items[j] = s
		}
	}
}
func dice(a, b string) float64 {
	a, b = strings.ToLower(a), strings.ToLower(b)
	if a == b {
		return 1
	}
	bg := func(s string) map[string]int {
		m := map[string]int{}
		r := []rune(s)
		for i := 0; i+1 < len(r); i++ {
			m[string(r[i:i+2])]++
		}
		return m
	}
	x, y := bg(a), bg(b)
	nx, ny, inter := 0, 0, 0
	for k, v := range x {
		nx += v
		if w, ok := y[k]; ok {
			if v < w {
				inter += v
			} else {
				inter += w
			}
		}
	}
	for _, v := range y {
		ny += v
	}
	if nx+ny == 0 {
		return 0
	}
	return 2 * float64(inter) / float64(nx+ny)
}

// ----------------------------------------------------------------------------- types
type Cfg struct {
	Company, Domain, Scope, Base, Live, Work, Known, Archive string
	Token, ChatID, PanelURL, GHToken, PDCPKey, Ports         string
	Perms, Slots, Keep, Threads, Rate, MassRate, MaxMsgs     int
	Interval                                                 time.Duration
	MinFreeMB                                                uint64
	WordlistDir, Rs                                           string
}
type TCfg struct {
	IntervalMin *int  `json:"interval_min"`
	MaxPerms    *int  `json:"max_permutations"`
	EnablePerms *bool `json:"enable_permutations"`
	EnableJS    *bool `json:"enable_js"`
	ExactOnly   *bool `json:"exact_only"`
	Wordlists   []string `json:"wordlists"`
}
type Status struct {
	State   string `json:"state"`
	Stage   string `json:"stage"`
	Idx     int    `json:"idx"`
	Total   int    `json:"total"`
	Detail  string `json:"detail"`
	Cycle   int    `json:"cycle"`
	Started int64  `json:"started"`
	Updated int64  `json:"updated"`
	NextRun int64  `json:"next_run"`
	PID     int    `json:"pid"`
	Error   string `json:"error"`
	Wordlist string `json:"wordlist,omitempty"`
	Resumed bool   `json:"resumed,omitempty"`
}
type CycleState struct {
	Cycle int `json:"cycle"`
	RunID string `json:"run_id"`
	Incomplete bool `json:"incomplete"`
}
type Host struct {
	Input            string            `json:"input"`
	URL              string            `json:"url"`
	Port             string            `json:"port"`
	Scheme           string            `json:"scheme,omitempty"`
	Status           int               `json:"status_code"`
	Title            string            `json:"title"`
	Server           string            `json:"webserver"`
	Tech             []string          `json:"tech"`
	IP               string            `json:"host_ip"`
	CL               int               `json:"content_length"`
	CNAME            []string          `json:"cname"`
	ScannedAt        int64             `json:"scanned_at,omitempty"`
	FirstSeen        int64             `json:"first_seen,omitempty"`
	LastSeen         int64             `json:"last_seen,omitempty"`
	Headers          map[string]string `json:"headers,omitempty"`
	Body             string            `json:"body,omitempty"`
	BodyTruncated    bool              `json:"body_truncated"`
	ResponseCaptured bool              `json:"response_captured,omitempty"`
	CDNName          string            `json:"cdn_name,omitempty"`
	Live             bool              `json:"live,omitempty"`
}
type Rec struct {
	URL    string   `json:"url"`
	Status int      `json:"status"`
	Title  string   `json:"title"`
	CL     int      `json:"cl"`
	Tech   []string `json:"tech"`
	IP     string   `json:"ip"`
}
type AssetSource struct {
	Name      string `json:"name"`
	FirstSeen int64  `json:"first_seen"`
}
type Asset struct {
	Host          string        `json:"host"`
	FirstSeen     int64         `json:"first_seen"`
	LastSeen      int64         `json:"last_seen"`
	FirstResolved int64         `json:"first_resolved,omitempty"`
	EverResolved  bool          `json:"ever_resolved"`
	Sources       []AssetSource `json:"sources"`
}
type DNSRecord struct {
	Host     string   `json:"host"`
	TS       int64    `json:"ts"`
	Run      string   `json:"run"`
	Resolved bool     `json:"resolved"`
	IPs      []string `json:"ips"`
}
type DNSOnlyStats struct {
	TotalObservations int    `json:"total_observations"`
	LastCycle         string `json:"last_cycle"`
	LastCycleCount    int    `json:"last_cycle_count"`
}
type Doc struct {
	Name string
	Data []byte
}
type Event struct {
	TS     int64  `json:"ts"`
	Run    string `json:"run"`
	Sev    string `json:"sev"`
	Type   string `json:"type"`
	Title  string `json:"title"`
	Target string `json:"target"`
	Detail string `json:"detail"`
	Doc    *Doc   `json:"-"`
}
type T struct {
	C               Cfg
	statusMu        sync.Mutex
	reScope, reFind *regexp.Regexp
	exclusions      []*regexp.Regexp
	tc              TCfg
	st              Status
	cycle           int
	runID           string
	discoveryMu     sync.Mutex
	discoveries     map[string]map[string]struct{}
}

func (t *T) status(state string, idx int, detail string) {
	t.statusMu.Lock()
	defer t.statusMu.Unlock()
	t.st.State, t.st.Idx, t.st.Detail = state, idx, detail
	t.st.Stage = ""
	if idx >= 0 && idx < len(stages) {
		t.st.Stage = stages[idx]
	}
	t.st.Total, t.st.Cycle, t.st.PID, t.st.Updated = len(stages), t.cycle, os.Getpid(), time.Now().Unix()
	b, e := json.Marshal(t.st)
	if e == nil {
		_ = writeAtomic(filepath.Join(t.C.Live, "status.json"), b)
	}
}
func (t *T) heartbeat() {
	tk := time.NewTicker(10 * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-rootCtx.Done():
			return
		case <-tk.C:
			t.statusMu.Lock()
			t.st.Updated = time.Now().Unix()
			t.st.PID = os.Getpid()
			b, e := json.Marshal(t.st)
			if e == nil {
				_ = writeAtomic(filepath.Join(t.C.Live, "status.json"), b)
			}
			t.statusMu.Unlock()
		}
	}
}
func (t *T) perms() int {
	if t.tc.MaxPerms != nil && *t.tc.MaxPerms > 0 {
		return *t.tc.MaxPerms
	}
	return t.C.Perms
}
func (t *T) loadTCfg() {
	t.tc = TCfg{}
	if b, e := os.ReadFile(filepath.Join(t.C.Live, "config.json")); e == nil {
		_ = json.Unmarshal(b, &t.tc)
	}
}
func (t *T) cycleStatePath() string { return filepath.Join(t.C.Live, "cycle_state.json") }
func (t *T) saveCycleState(incomplete bool) {
	b, _ := json.Marshal(CycleState{Cycle: t.cycle, RunID: t.runID, Incomplete: incomplete})
	_ = writeAtomic(t.cycleStatePath(), b)
}
func (t *T) prepareCycle() {
	var previous CycleState
	if b, e := os.ReadFile(t.cycleStatePath()); e == nil { _ = json.Unmarshal(b, &previous) }
	if previous.Incomplete && previous.Cycle > 0 && previous.RunID != "" {
		t.cycle, t.runID, t.st.Resumed = previous.Cycle, previous.RunID, true
	} else {
		t.cycle, t.runID, t.st.Resumed = previous.Cycle+1, time.Now().Format("2006-01-02_15-04-05"), false
	}
	t.saveCycleState(true)
}
func (t *T) selectedWordlist() string {
	allowed := map[string]bool{"small": true, "medium": true, "large": true}
	seen := map[string]bool{}
	var selected []string
	for _, wanted := range []string{"small", "medium", "large"} {
		for _, raw := range t.tc.Wordlists {
			name := strings.ToLower(strings.TrimSpace(raw))
			if name == wanted && allowed[name] && !seen[name] { selected = append(selected, name); seen[name] = true }
		}
	}
	if len(selected) == 0 { return "" }
	return selected[(t.cycle-1)%len(selected)]
}
func (t *T) loadExclusions() {
	t.exclusions = nil
	p := filepath.Join(t.C.Base, "result", t.C.Company, "exclusions.txt")
	for _, l := range readLines(p) {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		if !strings.HasPrefix(l, "(?i)") {
			l = "(?i)" + l
		}
		if r, e := regexp.Compile(l); e == nil {
			t.exclusions = append(t.exclusions, r)
		} else {
			logf("invalid exclusion: %s", l)
		}
	}
}
func (t *T) isExcluded(h string) bool {
	for _, r := range t.exclusions {
		if r.MatchString(h) {
			return true
		}
	}
	return false
}
func (t *T) isInScope(h string) bool {
	h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
	return h != "" && t.reScope != nil && t.reScope.MatchString(h) && !t.isExcluded(h)
}
func (t *T) isExact() bool {
	if t.tc.ExactOnly != nil {
		return *t.tc.ExactOnly
	}
	return t.C.Scope == t.C.Domain
}
func (t *T) interval() time.Duration {
	if t.tc.IntervalMin != nil && *t.tc.IntervalMin >= 5 {
		return time.Duration(*t.tc.IntervalMin) * time.Minute
	}
	return t.C.Interval
}

// ----------------------------------------------------------------------------- command execution
func lowPrio(name string, args []string) (string, []string) {
	if np, e := exec.LookPath("nice"); e == nil {
		return np, append([]string{"-n", "10", name}, args...)
	}
	return name, args
}
func newCmd(ctx context.Context, name string, args ...string) *exec.Cmd {
	bin, argv := lowPrio(name, args)
	cmd := exec.CommandContext(ctx, bin, argv...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = 5 * time.Second
	cmd.Stderr = os.Stderr
	return cmd
}
func have(tool string) bool { _, e := exec.LookPath(tool); return e == nil }
func (t *T) run(timeout time.Duration, name string, args ...string) error {
	ctx, cancel := context.WithTimeout(rootCtx, timeout)
	defer cancel()
	return newCmd(ctx, name, args...).Run()
}
func (t *T) stream(timeout time.Duration, name string, args []string, fn func(string)) error {
	ctx, cancel := context.WithTimeout(rootCtx, timeout)
	defer cancel()
	cmd := newCmd(ctx, name, args...)
	pipe, e := cmd.StdoutPipe()
	if e != nil {
		return e
	}
	if e = cmd.Start(); e != nil {
		return e
	}
	sc := bufio.NewScanner(pipe)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	for sc.Scan() {
		fn(sc.Text())
	}
	scanErr := sc.Err()
	io.Copy(io.Discard, pipe)
	waitErr := cmd.Wait()
	if scanErr != nil {
		return scanErr
	}
	return waitErr
}

// ----------------------------------------------------------------------------- discovery
func (t *T) recordDiscovery(host, source string) {
	if source == "" || !t.isInScope(host) {
		return
	}
	t.discoveryMu.Lock()
	defer t.discoveryMu.Unlock()
	if t.discoveries == nil {
		t.discoveries = map[string]map[string]struct{}{}
	}
	if t.discoveries[host] == nil {
		t.discoveries[host] = map[string]struct{}{}
	}
	t.discoveries[host][source] = struct{}{}
}

func loadAssets(path string) map[string]Asset {
	assets := map[string]Asset{}
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &assets)
	}
	if assets == nil {
		assets = map[string]Asset{}
	}
	return assets
}

// saveDNS records observations, including hosts for which no A answer was seen.
// A negative row means no successful answer in this cycle, not proven NXDOMAIN.
// Retained hosts are retried each cycle so an old positive cannot remain live.
func (t *T) saveDNS(attempted map[string]struct{}, resolved map[string]map[string]struct{}) {
	now := time.Now().Unix()
	assets := loadAssets(filepath.Join(t.C.Live, "assets.json"))
	rows := make([]DNSRecord, 0, len(attempted))
	t.discoveryMu.Lock()
	defer t.discoveryMu.Unlock()
	for _, host := range keys(attempted) {
		if !t.isInScope(host) {
			continue
		}
		ipSet := map[string]struct{}{}
		for raw := range resolved[host] {
			if ip := net.ParseIP(raw); ip != nil {
				ipSet[ip.String()] = struct{}{}
			}
		}
		ips := keys(ipSet)
		if ips == nil {
			ips = []string{}
		}
		positive := len(ips) > 0
		rows = append(rows, DNSRecord{Host: host, TS: now, Run: t.runID, Resolved: positive, IPs: ips})
		asset := assets[host]
		asset.Host = host
		if asset.FirstSeen == 0 {
			asset.FirstSeen = now
		}
		if positive || len(t.discoveries[host]) > 0 {
			asset.LastSeen = now
		}
		if positive {
			asset.EverResolved = true
			if asset.FirstResolved == 0 {
				asset.FirstResolved = now
			}
		}
		sourceTimes := map[string]int64{}
		for _, source := range asset.Sources {
			sourceTimes[source.Name] = source.FirstSeen
		}
		for source := range t.discoveries[host] {
			if _, exists := sourceTimes[source]; !exists {
				sourceTimes[source] = now
			}
		}
		asset.Sources = []AssetSource{}
		for name, first := range sourceTimes {
			asset.Sources = append(asset.Sources, AssetSource{Name: name, FirstSeen: first})
		}
		sort.Slice(asset.Sources, func(i, j int) bool { return asset.Sources[i].Name < asset.Sources[j].Name })
		assets[host] = asset
	}
	b, _ := json.MarshalIndent(rows, "", "  ")
	_ = writeAtomic(filepath.Join(t.C.Live, "dns.json"), b)
	_ = writeAtomic(filepath.Join(t.C.Live, "dns_cycles", t.runID, "dns.json"), b)
	_ = writeAtomic(filepath.Join(t.C.Archive, t.runID, "dns.json"), b)
	b, _ = json.MarshalIndent(assets, "", "  ")
	_ = writeAtomic(filepath.Join(t.C.Live, "assets.json"), b)
}

// compactDNSOnly removes resolved names that produced no HTTP service. The
// names and their DNS answers are intentionally not retained; only counts
// survive. Remembering the last run makes retries of one cycle idempotent.
func (t *T) compactDNSOnly(names []string, observedCount int) {
	drop := map[string]struct{}{}
	for _, host := range names {
		if t.isInScope(host) {
			drop[strings.ToLower(strings.TrimSuffix(host, "."))] = struct{}{}
		}
	}
	statsPath := filepath.Join(t.C.Live, "dns_only_stats.json")
	stats := DNSOnlyStats{}
	if b, err := os.ReadFile(statsPath); err == nil {
		_ = json.Unmarshal(b, &stats)
	}
	if stats.LastCycle == t.runID {
		stats.TotalObservations -= stats.LastCycleCount
	}
	stats.TotalObservations += observedCount
	if stats.TotalObservations < 0 {
		stats.TotalObservations = observedCount
	}
	stats.LastCycle, stats.LastCycleCount = t.runID, observedCount
	if b, err := json.MarshalIndent(stats, "", "  "); err == nil {
		_ = writeAtomic(statsPath, b)
	}
	if len(drop) == 0 {
		return
	}

	assetsPath := filepath.Join(t.C.Live, "assets.json")
	assets := loadAssets(assetsPath)
	for host := range drop {
		delete(assets, host)
	}
	if b, err := json.MarshalIndent(assets, "", "  "); err == nil {
		_ = writeAtomic(assetsPath, b)
	}
	paths := []string{filepath.Join(t.C.Live, "dns.json")}
	for _, root := range []string{filepath.Join(t.C.Live, "dns_cycles"), t.C.Archive} {
		if entries, err := os.ReadDir(root); err == nil {
			for _, entry := range entries {
				if entry.IsDir() {
					paths = append(paths, filepath.Join(root, entry.Name(), "dns.json"))
				}
			}
		}
	}
	for _, path := range paths {
		var rows []DNSRecord
		if b, err := os.ReadFile(path); err == nil && json.Unmarshal(b, &rows) == nil {
			kept := rows[:0]
			for _, row := range rows {
				if _, remove := drop[strings.ToLower(strings.TrimSuffix(row.Host, "."))]; !remove {
					kept = append(kept, row)
				}
			}
			if b, err := json.MarshalIndent(kept, "", "  "); err == nil {
				_ = writeAtomic(path, b)
			}
		}
	}
	for _, path := range []string{filepath.Join(t.C.Live, "all_subdomains.txt"), filepath.Join(t.C.Known, "subdomains.txt")} {
		if !fileExists(path) {
			continue
		}
		kept := []string{}
		for _, host := range readLines(path) {
			if _, remove := drop[strings.ToLower(strings.TrimSuffix(host, "."))]; !remove {
				kept = append(kept, host)
			}
		}
		writeLines(path, sortedUnique(kept))
	}
}

func (t *T) extract(text string, out map[string]struct{}) {
	for _, m := range t.reFind.FindAllString(strings.ToLower(text), -1) {
		m = strings.TrimLeft(m, "._-")
		if t.isInScope(m) {
			out[m] = struct{}{}
		}
	}
}
func (t *T) passive() map[string]struct{} {
	out := map[string]struct{}{t.C.Domain: {}}
	var mu sync.Mutex
	merge := func(source string, m map[string]struct{}) {
		mu.Lock()
		for k := range m {
			out[k] = struct{}{}
			t.recordDiscovery(k, source)
		}
		mu.Unlock()
	}
	addText := func(source, s string) { m := map[string]struct{}{}; t.extract(s, m); merge(source, m) }
	var wg sync.WaitGroup
	sem := make(chan struct{}, 3)
	job := func(name string, f func()) {
		select {
		case sem <- struct{}{}:
		case <-rootCtx.Done():
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() {
				if r := recover(); r != nil {
					logf("passive %s crashed: %v", name, r)
				}
			}()
			f()
		}()
	}
	tool := func(name string, args ...string) {
		if !have(name) {
			return
		}
		job(name, func() {
			m := map[string]struct{}{}
			e := t.stream(25*time.Minute, name, args, func(l string) { t.extract(l, m) })
			if e != nil {
				logf("%s finished with: %v", name, e)
			}
			merge(name, m)
		})
	}
	d := t.C.Domain
	tool("subfinder", "-d", d, "-all", "-silent")
	tool("assetfinder", "--subs-only", d)
	tool("findomain", "-t", d, "-q")
	tool("waybackurls", d)
	if t.C.PDCPKey != "" {
		tool("chaos", "-d", d, "-key", t.C.PDCPKey, "-silent")
	}
	if t.C.GHToken != "" && have("github-subdomains") {
		job("github-subdomains", func() {
			f := filepath.Join(t.C.Work, "ghsub.txt")
			_ = t.run(10*time.Minute, "github-subdomains", "-d", d, "-t", t.C.GHToken, "-o", f)
			for _, l := range readLines(f) {
				addText("github-subdomains", l)
			}
			_ = os.Remove(f)
		})
	}
	job("crt.sh", func() { t.crtsh(func(s string) { addText("crt.sh", s) }) })
	job("rapiddns", func() {
		for p := 1; p <= 3; p++ {
			b, e := httpGet(fmt.Sprintf("https://rapiddns.io/s/%s?page=%d", d, p), 60*time.Second, 8<<20)
			if e != nil || len(b) == 0 {
				return
			}
			addText("rapiddns", string(b))
			time.Sleep(2 * time.Second)
		}
	})
	wg.Wait()
	return out
}
func (t *T) crtsh(add func(string)) {
	for try := 0; try < 3; try++ {
		ctx, cancel := context.WithTimeout(rootCtx, 90*time.Second)
		req, _ := http.NewRequestWithContext(ctx, "GET", "https://crt.sh/?q=%25."+t.C.Domain+"&output=json", nil)
		req.Header.Set("User-Agent", "Mozilla/5.0")
		resp, e := http.DefaultClient.Do(req)
		if e == nil && resp.StatusCode == 200 {
			dec := json.NewDecoder(io.LimitReader(resp.Body, 100<<20))
			if _, x := dec.Token(); x == nil {
				for dec.More() {
					var row struct {
						Name string `json:"name_value"`
					}
					if dec.Decode(&row) != nil {
						break
					}
					add(row.Name)
				}
			}
			resp.Body.Close()
			cancel()
			return
		}
		if resp != nil {
			resp.Body.Close()
		}
		cancel()
		select {
		case <-rootCtx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}
func (t *T) dnsgenWith(inputs []string, wordlist string) []string {
	in := filepath.Join(t.C.Work, "dnsgen.in")
	writeLines(in, sortedUnique(inputs))
	args := []string{"--fast"}
	if wordlist != "" {
		args = []string{"-w", wordlist}
	}
	args = append(args, in)
	res := &Reservoir{cap: t.perms()}
	e := t.stream(25*time.Minute, "dnsgen", args, func(l string) {
		l = strings.ToLower(strings.TrimSpace(l))
		if t.isInScope(l) {
			res.Add(l)
		}
	})
	if e != nil {
		logf("dnsgen finished with: %v", e)
	}
	_ = os.Remove(in)
	return sortedUnique(res.items)
}
func (t *T) dnsgen(inputs []string, withWordlist bool) []string {
	if withWordlist {
		if t.st.Wordlist == "" { return nil }
		return t.dnsgenWith(inputs, filepath.Join(t.C.WordlistDir, t.st.Wordlist+".txt"))
	}
	return t.dnsgenWith(inputs, "")
}
func (t *T) massdns(names []string, tag string) map[string][]string {
	res := map[string][]string{}
	if len(names) == 0 {
		return res
	}
	in := filepath.Join(t.C.Work, tag+".in")
	out := filepath.Join(t.C.Work, tag+".out")
	writeLines(in, sortedUnique(names))
	e := t.run(45*time.Minute, "massdns", "-r", t.C.Rs, "-t", "A", "-o", "S", "-s", strconv.Itoa(t.C.MassRate), "--socket-count", "1", "-w", out, in)
	if e != nil {
		logf("massdns %s finished with: %v", tag, e)
	}
	f, e := os.Open(out)
	if e == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 2<<20)
		for sc.Scan() {
			p := strings.Fields(sc.Text())
			if len(p) >= 3 && p[1] == "A" {
				n := strings.ToLower(strings.TrimSuffix(p[0], "."))
				if t.isInScope(n) {
					res[n] = append(res[n], p[2])
				}
			}
		}
		f.Close()
	}
	_ = os.Remove(in)
	_ = os.Remove(out)
	return res
}
func (t *T) wildcard() bool {
	ctx, cancel := context.WithTimeout(rootCtx, 6*time.Second)
	defer cancel()
	_, e := (&net.Resolver{}).LookupHost(ctx, fmt.Sprintf("wc-%d%d.%s", rand.Intn(1000000), rand.Intn(1000000), t.C.Domain))
	return e == nil
}

// Parse the original HTTPX input separately from its URL. The latter can be a
// redirect destination; using it as the crawl seed would cross host boundaries.
func parseHostPort(input string) (string, string, string) {
	input = strings.TrimSpace(input)
	scheme := ""
	if strings.Contains(input, "://") {
		if u, e := url.Parse(input); e == nil {
			scheme = u.Scheme
			port := u.Port()
			return strings.ToLower(u.Hostname()), port, scheme
		}
	}
	if h, p, e := net.SplitHostPort(input); e == nil {
		return strings.ToLower(h), p, scheme
	}
	return strings.ToLower(strings.TrimSuffix(input, ".")), "", scheme
}
func chooseScheme(scheme, port, reportedURL, expectedHost string) string {
	if scheme == "http" || scheme == "https" {
		return scheme
	}
	// The port belongs to the original HTTPX input. It takes precedence over
	// a redirect URL, whose scheme/host may describe a different destination.
	if port == "80" {
		return "http"
	}
	if port == "443" {
		return "https"
	}
	if u, e := url.Parse(reportedURL); e == nil && strings.EqualFold(u.Hostname(), expectedHost) && (u.Scheme == "http" || u.Scheme == "https") {
		return u.Scheme
	}
	if port == "8443" || port == "9443" {
		return "https"
	}
	return "http"
}
func originURL(host, port, scheme string) string {
	if host == "" {
		return ""
	}
	if scheme != "http" && scheme != "https" {
		scheme = "http"
	}
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	h := host
	if strings.Contains(host, ":") {
		h = "[" + strings.Trim(host, "[]") + "]"
	}
	if port != "" {
		h = net.JoinHostPort(strings.Trim(host, "[]"), port)
	}
	return (&url.URL{Scheme: scheme, Host: h}).String()
}
func normalizeHTTPURL(raw string, expectedHost string) (string, string, bool) {
	u, e := url.Parse(strings.TrimSpace(raw))
	if e != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", "", false
	}
	h := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if !strings.EqualFold(h, expectedHost) {
		return "", "", false
	}
	port := u.Port()
	if (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443") {
		port = ""
	}
	host := h
	if port != "" {
		host = net.JoinHostPort(h, port)
	}
	u.Host = host
	u.Fragment = ""
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String(), u.EscapedPath() + func() string {
		if u.RawQuery != "" {
			return "?" + u.RawQuery
		}
		return ""
	}(), true
}
func hostOrigin(h Host) string { return originURL(h.Input, h.Port, h.Scheme) }

const maxSnapshotBody = 16 << 10

// bytePrefix keeps stored previews bounded without cutting a UTF-8 code point.
func bytePrefix(s string, limit int) string {
	if len(s) <= limit {
		return strings.ToValidUTF8(s, "")
	}
	s = s[:limit]
	for !utf8.ValidString(s) && len(s) > 0 {
		s = s[:len(s)-1]
	}
	return s
}

func snapshotHeaders(raw map[string]interface{}) map[string]string {
	if len(raw) == 0 {
		return nil
	}
	// Retain useful response headers while bounding oversized server output.
	keys := make([]string, 0, len(raw))
	for key := range raw {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := map[string]string{}
	remaining := 64 << 10
	for _, key := range keys {
		if len(out) >= 128 || remaining <= len(key) {
			break
		}
		value := ""
		switch v := raw[key].(type) {
		case string:
			value = v
		case []interface{}:
			parts := make([]string, 0, len(v))
			for _, item := range v {
				parts = append(parts, fmt.Sprint(item))
			}
			value = strings.Join(parts, ", ")
		default:
			value = fmt.Sprint(v)
		}
		value = bytePrefix(value, remaining-len(key))
		out[key] = value
		remaining -= len(key) + len(value)
	}
	return out
}

func (t *T) parseHTTPXRecord(data []byte, observedAt int64) (Host, bool) {
	var r struct {
		Input     string                 `json:"input"`
		URL       string                 `json:"url"`
		Port      interface{}            `json:"port"`
		Status    int                    `json:"status_code"`
		Title     string                 `json:"title"`
		Server    string                 `json:"webserver"`
		Tech      []string               `json:"tech"`
		HostIP    string                 `json:"host_ip"`
		A         []string               `json:"a"`
		CL        int                    `json:"content_length"`
		CNAME     []string               `json:"cname"`
		Timestamp string                 `json:"timestamp"`
		Headers   map[string]interface{} `json:"header"`
		Body      string                 `json:"body"`
		CDNName   string                 `json:"cdn_name"`
	}
	if json.Unmarshal(data, &r) != nil {
		return Host{}, false
	}
	host, inputPort, inputScheme := parseHostPort(r.Input)
	port := strings.TrimSpace(fmt.Sprint(r.Port))
	if port == "<nil>" || port == "" {
		port = inputPort
	}
	if host == "" {
		if u, err := url.Parse(r.URL); err == nil {
			host = strings.ToLower(u.Hostname())
		}
	}
	if !t.isInScope(host) || r.Status <= 0 {
		return Host{}, false
	}
	scheme := chooseScheme(inputScheme, port, r.URL, host)
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	canonical := originURL(host, port, scheme)
	if canonical == "" {
		return Host{}, false
	}
	if stamp, err := time.Parse(time.RFC3339Nano, r.Timestamp); err == nil {
		observedAt = stamp.Unix()
	}
	h := Host{
		Input: host, URL: canonical, Port: port, Scheme: scheme, Status: r.Status,
		Title: strings.TrimSpace(clip(r.Title, 200)), Server: r.Server,
		Tech: r.Tech, IP: r.HostIP, CL: r.CL, CNAME: r.CNAME,
		ScannedAt: observedAt, Headers: snapshotHeaders(r.Headers),
		Body: bytePrefix(r.Body, maxSnapshotBody), BodyTruncated: len(r.Body) > maxSnapshotBody,
		ResponseCaptured: true,
		CDNName:          r.CDNName,
	}
	if h.IP == "" && len(r.A) > 0 {
		h.IP = r.A[0]
	}
	return h, true
}

func (t *T) probe(in string) []Host {
	raw := filepath.Join(t.C.Work, "httpx.raw")
	args := []string{"-l", in, "-ports", t.C.Ports, "-silent", "-json", "-include-response", "-response-size-to-save", strconv.Itoa(maxSnapshotBody + 1), "-status-code", "-title", "-tech-detect", "-web-server", "-ip", "-cl", "-cname", "-random-agent", "-follow-redirects", "-maxr", "5", "-timeout", "8", "-retries", "1", "-threads", strconv.Itoa(t.C.Threads), "-rate-limit", strconv.Itoa(t.C.Rate), "-o", raw}
	if fileExists(t.C.Rs) {
		args = append(args, "-r", t.C.Rs)
	}
	if e := t.run(60*time.Minute, "httpx", args...); e != nil {
		logf("httpx finished with: %v", e)
	}
	best := map[string]Host{}
	f, e := os.Open(raw)
	if e != nil {
		return nil
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	for sc.Scan() {
		h, ok := t.parseHTTPXRecord(sc.Bytes(), time.Now().Unix())
		if !ok {
			continue
		}
		key := hostKey(h)
		if previous, exists := best[key]; !exists || h.CL > previous.CL {
			best[key] = h
		}
	}
	hs := make([]Host, 0, len(best))
	for _, h := range best {
		hs = append(hs, h)
	}
	sort.Slice(hs, func(i, j int) bool { return hostKey(hs[i]) < hostKey(hs[j]) })
	return hs
}

// ----------------------------------------------------------------------------- cumulative HTTPX inventory
func hostKey(h Host) string { return strings.ToLower(h.Input) + "|" + h.Port + "|" + h.Scheme }
func loadHostHistory(path string) map[string]Host {
	m := map[string]Host{}
	b, e := os.ReadFile(path)
	if e != nil {
		return m
	}
	var hs []Host
	if json.Unmarshal(b, &hs) == nil {
		for _, h := range hs {
			m[hostKey(h)] = h
		}
	}
	return m
}
func saveHTTPX(t *T, hosts []Host) {
	if hosts == nil {
		hosts = []Host{}
	}
	historyPath := filepath.Join(t.C.Live, "httpx_results_all.json")
	history := loadHostHistory(historyPath)
	for key, old := range history {
		old.Live = false
		history[key] = old
	}
	// New service records keep their lifecycle independently of cycle pruning.
	// During migration, use the earliest retained observation when available.
	needFirst := map[string]struct{}{}
	for _, h := range hosts {
		if history[hostKey(h)].FirstSeen == 0 {
			needFirst[hostKey(h)] = struct{}{}
		}
	}
	earliest := retainedHTTPFirstSeen(t, needFirst)
	for i := range hosts {
		h := &hosts[i]
		h.Live = true
		if h.ScannedAt == 0 {
			h.ScannedAt = time.Now().Unix()
		}
		h.LastSeen = h.ScannedAt
		h.FirstSeen = history[hostKey(*h)].FirstSeen
		if h.FirstSeen == 0 {
			h.FirstSeen = earliest[hostKey(*h)]
		}
		if h.FirstSeen == 0 || h.FirstSeen > h.ScannedAt {
			h.FirstSeen = h.ScannedAt
		}
	}
	// One immutable snapshot per cycle.
	sort.Slice(hosts, func(i, j int) bool { return hostKey(hosts[i]) < hostKey(hosts[j]) })
	b, _ := json.MarshalIndent(hosts, "", "  ")
	_ = writeAtomic(filepath.Join(t.C.Live, "httpx_results.json"), b)
	ad := filepath.Join(t.C.Archive, t.runID)
	_ = os.MkdirAll(ad, 0755)
	_ = writeAtomic(filepath.Join(ad, "httpx_results.json"), b)
	cycleDir := filepath.Join(t.C.Live, "httpx_cycles", t.runID)
	_ = os.MkdirAll(cycleDir, 0755)
	_ = writeAtomic(filepath.Join(cycleDir, "httpx_results.json"), b)
	var cycleURLs []string
	for _, h := range hosts {
		cycleURLs = append(cycleURLs, h.URL)
	}
	cycleURLs = sortedUnique(cycleURLs)
	writeLines(filepath.Join(ad, "url_httpx.txt"), cycleURLs)
	writeLines(filepath.Join(cycleDir, "url_httpx.txt"), cycleURLs)
	writeLines(filepath.Join(t.C.Live, "httpx_live_urls.txt"), cycleURLs)
	// Cumulative service inventory: one current record per (hostname, port, scheme).
	for _, h := range hosts {
		history[hostKey(h)] = h
	}
	all := make([]Host, 0, len(history))
	for _, h := range history {
		all = append(all, h)
	}
	sort.Slice(all, func(i, j int) bool { return hostKey(all[i]) < hostKey(all[j]) })
	allJSON, _ := json.MarshalIndent(all, "", "  ")
	_ = writeAtomic(historyPath, allJSON)
	var index bytes.Buffer
	encoder := json.NewEncoder(&index)
	encoder.SetEscapeHTML(false)
	for _, h := range all {
		if err := encoder.Encode(h); err != nil {
			index.Reset()
			break
		}
	}
	if index.Len() > 0 || len(all) == 0 {
		_ = writeAtomic(filepath.Join(t.C.Live, "httpx_index.jsonl"), index.Bytes())
	}
	var allURLs []string
	for _, h := range all {
		allURLs = append(allURLs, h.URL)
	}
	allURLs = sortedUnique(allURLs)
	writeLines(filepath.Join(t.C.Live, "url_httpx.txt"), allURLs)
	// Small dashboard summary keeps company pages O(number of domains) instead
	// of decoding the cumulative HTTP inventory on every visit.
	hostNames := map[string]struct{}{}
	statuses := map[string]int{"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0}
	var lastActivity int64
	for _, h := range all {
		if h.Input != "" {
			hostNames[strings.ToLower(strings.TrimSuffix(h.Input, "."))] = struct{}{}
		}
		bucket := h.Status / 100
		if bucket >= 2 && bucket <= 5 {
			statuses[fmt.Sprintf("%dxx", bucket)]++
		}
		if h.LastSeen > lastActivity {
			lastActivity = h.LastSeen
		}
		if h.ScannedAt > lastActivity {
			lastActivity = h.ScannedAt
		}
	}
	summary := struct {
		Subdomains   int            `json:"subdomains"`
		Services     int            `json:"services"`
		Statuses     map[string]int `json:"statuses"`
		LastActivity int64          `json:"last_activity"`
	}{len(hostNames), len(all), statuses, lastActivity}
	if summaryJSON, err := json.Marshal(summary); err == nil {
		_ = writeAtomic(filepath.Join(t.C.Live, "http_summary.json"), summaryJSON)
	}
}

func retainedHTTPFirstSeen(t *T, need map[string]struct{}) map[string]int64 {
	first := map[string]int64{}
	if len(need) == 0 {
		return first
	}
	for _, root := range []string{filepath.Join(t.C.Live, "httpx_cycles"), t.C.Archive} {
		entries, _ := os.ReadDir(root)
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			stamp, _ := time.ParseInLocation("2006-01-02_15-04-05", entry.Name(), time.Local)
			for key, h := range loadHostHistory(filepath.Join(root, entry.Name(), "httpx_results.json")) {
				if _, required := need[key]; !required {
					continue
				}
				seen := h.FirstSeen
				if seen == 0 {
					seen = h.ScannedAt
				}
				if seen == 0 && !stamp.IsZero() {
					seen = stamp.Unix()
				}
				if seen > 0 && (first[key] == 0 || seen < first[key]) {
					first[key] = seen
				}
			}
		}
	}
	return first
}

// ----------------------------------------------------------------------------- JavaScript tracking
func normKey(u string) string {
	p, e := url.Parse(u)
	if e != nil {
		return u
	}
	return strings.ToLower(p.Host) + reHashJS.ReplaceAllString(p.Path, "$1$2")
}
func fingerprint(b []byte) string {
	s := reUUID.ReplaceAllString(strings.ToLower(string(b)), "UUID")
	return sha([]byte(reHex.ReplaceAllString(s, "HEX")))
}
func prettyLines(b []byte) []string {
	s := strings.NewReplacer(";", ";\n", "{", "{\n", "}", "}\n").Replace(string(b))
	var o []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			o = append(o, l)
		}
	}
	return o
}
func lineDiff(oldB, newB []byte) (adds, dels []string) {
	ol, nl := prettyLines(oldB), prettyLines(newB)
	if len(ol) > 200000 || len(nl) > 200000 {
		return nil, nil
	}
	oc, nc := map[string]int{}, map[string]int{}
	for _, l := range ol {
		oc[l]++
	}
	for _, l := range nl {
		nc[l]++
	}
	for _, l := range nl {
		if oc[l] > 0 {
			oc[l]--
		} else {
			adds = append(adds, l)
		}
	}
	for _, l := range ol {
		if nc[l] > 0 {
			nc[l]--
		} else {
			dels = append(dels, l)
		}
	}
	return
}

type jsIdx struct {
	URL string `json:"url"`
	Sum string `json:"sum"`
	Raw string `json:"raw"`
}
type jsChg struct {
	URL, Kind  string
	Adds, Dels []string
	NAdd, NDel int
}

func (t *T) jsStage(hosts []Host) []Event {
	var urls []string
	seen := map[string]struct{}{}
	for _, h := range hosts {
		if h.Status >= 200 && h.Status < 400 {
			if _, ok := seen[h.URL]; !ok {
				seen[h.URL] = struct{}{}
				urls = append(urls, h.URL)
			}
		}
	}
	if len(urls) == 0 {
		return nil
	}
	js := map[string]struct{}{}
	in := filepath.Join(t.C.Work, "katana_js.in")
	writeLines(in, urls)
	if have("katana") {
		_ = t.stream(25*time.Minute, "katana", []string{"-list", in, "-silent", "-jc", "-d", "2", "-ct", "120", "-timeout", "10", "-c", "2", "-p", "1", "-rl", "30"}, func(l string) {
			l = strings.TrimSpace(l)
			if !reJSURL.MatchString(l) {
				return
			}
			u, e := url.Parse(l)
			if e == nil && t.isInScope(strings.ToLower(u.Hostname())) {
				js[l] = struct{}{}
			}
		})
	}
	_ = os.Remove(in)
	list := keys(js)
	if len(list) > 4000 {
		list = list[:4000]
	}
	writeLines(filepath.Join(t.C.Live, "js_urls.txt"), list)
	idxPath := filepath.Join(t.C.Known, "js_index.json")
	first := !fileExists(idxPath)
	index := map[string]jsIdx{}
	if b, e := os.ReadFile(idxPath); e == nil {
		_ = json.Unmarshal(b, &index)
	}
	jdir := filepath.Join(t.C.Known, "js")
	_ = os.MkdirAll(jdir, 0755)
	type got struct {
		u string
		b []byte
	}
	ch := make(chan string)
	out := make(chan got)
	var wg sync.WaitGroup
	workers := 3
	if len(list) < workers {
		workers = len(list)
	}
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for u := range ch {
				b, e := httpGet(u, 20*time.Second, 3<<20)
				if e == nil && len(b) > 0 && len(b) < 3<<20 {
					out <- got{u, b}
				}
			}
		}()
	}
	go func() {
		for _, u := range list {
			select {
			case ch <- u:
			case <-rootCtx.Done():
				break
			}
		}
		close(ch)
		wg.Wait()
		close(out)
	}()
	byHost := map[string][]jsChg{}
	var newList, modList []string
	for g := range out {
		key := normKey(g.u)
		fn := filepath.Join(jdir, sha([]byte(key))[:20]+".js.gz")
		fp := fingerprint(g.b)
		prev, ok := index[key]
		host := ""
		if p, e := url.Parse(g.u); e == nil {
			host = p.Scheme + "://" + p.Host
		}
		if !first {
			if ok && prev.Sum != fp {
				a, d := lineDiff(gzRead(fn), g.b)
				byHost[host] = append(byHost[host], jsChg{URL: g.u, Kind: "modified", Adds: a, Dels: d, NAdd: len(a), NDel: len(d)})
				modList = append(modList, g.u)
			} else if !ok {
				nl := prettyLines(g.b)
				a := nl
				if len(a) > 200 {
					a = a[:200]
				}
				byHost[host] = append(byHost[host], jsChg{URL: g.u, Kind: "added", Adds: a, NAdd: len(nl)})
				newList = append(newList, g.u)
			}
		}
		if !ok || prev.Sum != fp {
			gzWrite(fn, g.b)
		}
		index[key] = jsIdx{URL: g.u, Sum: fp, Raw: sha(g.b)}
	}
	ib, _ := json.Marshal(index)
	_ = writeAtomic(idxPath, ib)
	pruneOldest(jdir, 400<<20)
	jt := filepath.Join(t.C.Live, "js_tracking")
	_ = os.MkdirAll(jt, 0755)
	var hl []string
	for _, v := range index {
		hl = append(hl, v.URL+"  "+v.Raw)
	}
	sort.Strings(hl)
	writeLines(filepath.Join(jt, "prev_js_hashes.txt"), hl)
	writeLines(filepath.Join(jt, "new_js.txt"), newList)
	writeLines(filepath.Join(jt, "modified_js.txt"), modList)
	var evs []Event
	for host, chs := range byHost {
		sort.Slice(chs, func(i, j int) bool { return chs[i].NAdd+chs[i].NDel > chs[j].NAdd+chs[j].NDel })
		mod, add, total := 0, 0, 0
		var added strings.Builder
		var lines, snippet []string
		var full strings.Builder
		for i, c := range chs {
			if c.Kind == "modified" {
				mod++
			} else {
				add++
			}
			total += c.NAdd + c.NDel
			for _, l := range c.Adds {
				added.WriteString(l + "\n")
			}
			if i < 5 {
				p, _ := url.Parse(c.URL)
				name := filepath.Base(p.Path)
				mark := "~"
				if c.Kind == "added" {
					mark = "+"
				}
				lines = append(lines, fmt.Sprintf("%s %s  +%d -%d", mark, name, c.NAdd, c.NDel))
			}
			fmt.Fprintf(&full, "### %s: %s\n", c.Kind, c.URL)
			for _, l := range c.Dels {
				full.WriteString("-" + l + "\n")
				if len(snippet) < 12 {
					snippet = append(snippet, "-"+clip(l, 140))
				}
			}
			for _, l := range c.Adds {
				full.WriteString("+" + l + "\n")
				if len(snippet) < 12 {
					snippet = append(snippet, "+"+clip(l, 140))
				}
			}
		}
		if len(chs) > 5 {
			lines = append(lines, fmt.Sprintf("… and %d more", len(chs)-5))
		}
		sev := "MEDIUM"
		hits := map[string]struct{}{}
		for _, m := range reSecret.FindAllString(added.String(), -1) {
			hits[strings.ToLower(m)] = struct{}{}
		}
		detail := fmt.Sprintf("%d changes: %d modified, %d added\n%s", len(chs), mod, add, strings.Join(lines, "\n"))
		if len(hits) > 0 {
			sev = "HIGH"
			hk := keys(hits)
			if len(hk) > 5 {
				hk = hk[:5]
			}
			detail += "\n\nKeywords in changed code: " + strings.Join(hk, ", ")
		} else if total <= 6 {
			sev = "LOW"
		}
		detail += "\n\n" + clip(strings.Join(snippet, "\n"), 1200)
		data := full.String()
		if len(data) > 8<<20 {
			data = data[:8<<20]
		}
		evs = append(evs, Event{Sev: sev, Type: "js_changed", Title: "JavaScript Changed", Target: host, Detail: detail, Doc: &Doc{Name: "js_diff_" + strings.NewReplacer(":", "_", "/", "_").Replace(strings.TrimPrefix(host, "https://")) + ".diff", Data: []byte(data)}})
	}
	return evs
}

func compareHTTP(o, n Rec) (int, []string) {
	score := 0
	st := strconv.Itoa(n.Status)
	if o.Status != n.Status {
		st = fmt.Sprintf("%d -> %d", o.Status, n.Status)
	}
	if o.Status != n.Status {
		score++
	}
	lines := []string{"Status\n" + st}
	if o.Title != n.Title && dice(o.Title, n.Title) < 0.6 {
		score += 2
		lines = append(lines, "Title\n"+orNone(o.Title)+" -> "+orNone(n.Title))
	}
	d := n.CL - o.CL
	if iabs(d) >= 500 && float64(iabs(d))/float64(imax(o.CL, 1)) >= 0.3 {
		score++
		lines = append(lines, fmt.Sprintf("Content size\n%db -> %db (%+.0f%%)", o.CL, n.CL, float64(d)/float64(imax(o.CL, 1))*100))
	}
	os_, ns := map[string]bool{}, map[string]bool{}
	for _, x := range o.Tech {
		os_[x] = true
	}
	for _, x := range n.Tech {
		ns[x] = true
	}
	var tch []string
	for x := range ns {
		if !os_[x] {
			tch = append(tch, "+ "+x)
		}
	}
	for x := range os_ {
		if !ns[x] {
			tch = append(tch, "- "+x)
		}
	}
	if len(tch) > 0 {
		sort.Strings(tch)
		score++
		lines = append(lines, "Tech\n"+strings.Join(tch, "\n"))
	}
	// A selected backend IP can rotate behind any load balancer. Preserve it as
	// context for actual response changes, but never use it to trigger an alert.
	if score > 0 && o.IP != n.IP {
		lines = append(lines, "IP\n"+orNone(o.IP)+" -> "+orNone(n.IP))
	}
	return score, lines
}
func hostDetail(h Host) string {
	l := []string{fmt.Sprintf("Status\n%d", h.Status)}
	if h.Title != "" {
		l = append(l, "Title\n"+h.Title)
	}
	if h.Server != "" {
		l = append(l, "Server\n"+h.Server)
	}
	if len(h.Tech) > 0 {
		l = append(l, "Tech\n"+strings.Join(h.Tech, " - "))
	}
	if h.IP != "" {
		l = append(l, "IP\n"+h.IP)
	}
	return strings.Join(l, "\n")
}

// ----------------------------------------------------------------------------- Telegram
func (t *T) tgPost(method string, fields map[string]string, doc *Doc) (bool, int) {
	var body bytes.Buffer
	ctype := "application/x-www-form-urlencoded"
	if doc == nil {
		v := url.Values{}
		for k, x := range fields {
			v.Set(k, x)
		}
		body.WriteString(v.Encode())
	} else {
		mw := multipart.NewWriter(&body)
		for k, x := range fields {
			_ = mw.WriteField(k, x)
		}
		fw, e := mw.CreateFormFile("document", doc.Name)
		if e == nil {
			_, _ = fw.Write(doc.Data)
		}
		_ = mw.Close()
		ctype = mw.FormDataContentType()
	}
	req, e := http.NewRequestWithContext(rootCtx, "POST", "https://api.telegram.org/bot"+t.C.Token+"/"+method, &body)
	if e != nil {
		return false, 0
	}
	req.Header.Set("Content-Type", ctype)
	resp, e := (&http.Client{Timeout: 60 * time.Second}).Do(req)
	if e != nil {
		logf("telegram request failed: %v", e)
		return false, 0
	}
	defer resp.Body.Close()
	if resp.StatusCode == 400 || resp.StatusCode == 403 {
		logf("telegram rejected request (%d)", resp.StatusCode)
		return true, 0
	}
	var r struct {
		OK         bool `json:"ok"`
		Parameters struct {
			RetryAfter int `json:"retry_after"`
		} `json:"parameters"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&r)
	return r.OK, r.Parameters.RetryAfter
}
func (t *T) tgTry(text string, doc *Doc) bool {
	for a := 0; a < 3; a++ {
		if rootCtx.Err() != nil {
			return false
		}
		ok, wait := true, 0
		if text != "" {
			ok, wait = t.tgPost("sendMessage", map[string]string{"chat_id": t.C.ChatID, "text": text, "parse_mode": "HTML", "disable_web_page_preview": "true"}, nil)
		}
		if ok && doc != nil {
			ok, wait = t.tgPost("sendDocument", map[string]string{"chat_id": t.C.ChatID}, doc)
		}
		if ok {
			time.Sleep(1100 * time.Millisecond)
			return true
		}
		if wait <= 0 {
			wait = 2 * (a + 1)
		}
		time.Sleep(time.Duration(wait) * time.Second)
	}
	return false
}
func (t *T) tgSend(text string, doc *Doc) {
	if t.C.Token == "" || t.C.ChatID == "" {
		return
	}
	if t.tgTry(text, doc) {
		return
	}
	dir := filepath.Join(t.C.Known, "outbox")
	_ = os.MkdirAll(dir, 0755)
	id := strconv.FormatInt(time.Now().UnixNano(), 10)
	meta := map[string]string{"text": text}
	if doc != nil && len(doc.Data) < 45<<20 {
		_ = os.WriteFile(filepath.Join(dir, id+".doc"), doc.Data, 0644)
		meta["doc"] = doc.Name
	}
	b, _ := json.Marshal(meta)
	_ = os.WriteFile(filepath.Join(dir, id+".json"), b, 0644)
	pruneOldest(dir, 50<<20)
	logf("telegram failed; queued for retry")
}
func (t *T) flushOutbox() {
	if t.C.Token == "" || t.C.ChatID == "" {
		return
	}
	files, _ := filepath.Glob(filepath.Join(t.C.Known, "outbox", "*.json"))
	sort.Strings(files)
	for i, f := range files {
		if i >= 20 {
			break
		}
		var meta map[string]string
		b, e := os.ReadFile(f)
		if e != nil || json.Unmarshal(b, &meta) != nil {
			_ = os.Remove(f)
			continue
		}
		var doc *Doc
		dp := strings.TrimSuffix(f, ".json") + ".doc"
		if meta["doc"] != "" {
			if data, e := os.ReadFile(dp); e == nil {
				doc = &Doc{Name: meta["doc"], Data: data}
			}
		}
		if !t.tgTry(meta["text"], doc) {
			return
		}
		_ = os.Remove(f)
		_ = os.Remove(dp)
	}
}
func (t *T) header(icon, title string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s <b>%s</b>\n\n", icon, html.EscapeString(title))
	fmt.Fprintf(&b, "🏢 %s", html.EscapeString(t.C.Company))
	if t.C.Scope != t.C.Domain {
		fmt.Fprintf(&b, " (%s)", html.EscapeString(t.C.Scope))
	}
	if t.C.PanelURL != "" {
		fmt.Fprintf(&b, "\n📊 <a href=\"%s\">Open recon panel</a>", html.EscapeString(t.C.PanelURL))
	}
	b.WriteString("\n\n")
	return b.String()
}

type prefEntry struct {
	Sev     string `json:"sev"`
	Enabled bool   `json:"enabled"`
}

func (t *T) prefAllows(e Event) bool {
	var st struct {
		Prefs map[string]prefEntry `json:"prefs"`
	}
	b, x := os.ReadFile(filepath.Join(t.C.Base, "panel_state.json"))
	if x != nil || json.Unmarshal(b, &st) != nil {
		return true
	}
	key := e.Type
	p, ok := st.Prefs[key]
	if !ok {
		return true
	}
	if !p.Enabled {
		return false
	}
	lim, ok := severityRank[p.Sev]
	if !ok {
		return true
	}
	return severityRank[e.Sev] <= lim
}
func formatAggregateEvent(e Event) string {
	var b strings.Builder
	fmt.Fprintf(&b, "• <b>%s</b>\n", html.EscapeString(e.Title))
	if e.Target != "" {
		fmt.Fprintf(&b, "  🌐 <code>%s</code>\n", html.EscapeString(e.Target))
	}
	if e.Detail != "" {
		fmt.Fprintf(&b, "  %s\n", html.EscapeString(clip(e.Detail, 550)))
	}
	b.WriteString("\n")
	return b.String()
}
func (t *T) aggregateMessage(evs []Event) string {
	var b strings.Builder
	b.WriteString(t.header("📡", "Recon findings"))
	order := []string{"CRITICAL", "HIGH", "MEDIUM", "LOW"}
	total := 0
	for _, sev := range order {
		var group []Event
		for _, e := range evs {
			if e.Sev == sev {
				group = append(group, e)
			}
		}
		if len(group) == 0 {
			continue
		}
		fmt.Fprintf(&b, "%s <b>%s:</b> (%d)\n", severityIcon[sev], sev, len(group))
		for _, e := range group {
			block := formatAggregateEvent(e)
			if b.Len()+len(block) > 3700 {
				fmt.Fprintf(&b, "… remaining findings omitted to fit Telegram message\n\n")
				return b.String()
			}
			b.WriteString(block)
			total++
		}
	}
	_ = total
	return b.String()
}
func buildJSDoc(evs []Event) *Doc {
	var b strings.Builder
	for _, e := range evs {
		if e.Type != "js_changed" || e.Doc == nil {
			continue
		}
		b.WriteString("##### " + e.Target + "\n")
		b.Write(e.Doc.Data)
		b.WriteString("\n\n")
	}
	if b.Len() == 0 {
		return nil
	}
	return &Doc{Name: "javascript_changes.diff", Data: []byte(b.String())}
}
func formatJSMessage(e Event) string {
	if e.Doc == nil { return "" }
	lines := strings.Split(string(e.Doc.Data), "\n")
	shown := lines
	if len(shown) > 36 { shown = shown[:36] }
	code := strings.Join(shown, "\n")
	if len(code) > 2800 { code = code[:2800] }
	more := ""
	if len(lines) > len(shown) { more = fmt.Sprintf("\n… %d more lines", len(lines)-len(shown)) }
	return fmt.Sprintf("%s <b>JavaScript Changed</b>\n\n🌐 <code>%s</code>\n\n%s\n\n<pre><code class=\"language-javascript\">%s%s</code></pre>",
		severityIcon[e.Sev], html.EscapeString(e.Target), html.EscapeString(clip(e.Detail, 700)), html.EscapeString(code), html.EscapeString(more))
}
func (t *T) deliver(evs []Event) {
	if len(evs) == 0 {
		return
	}
	now := time.Now().Unix()
	f, e := os.OpenFile(filepath.Join(t.C.Live, "events.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if e == nil {
		for i := range evs {
			evs[i].TS, evs[i].Run = now, t.runID
			v := evs[i]
			v.Detail = clip(v.Detail, 6000)
			b, _ := json.Marshal(v)
			_, _ = f.Write(append(b, '\n'))
		}
		_ = f.Close()
	}
	if t.C.Token == "" || t.C.ChatID == "" {
		return
	}
	var kept []Event
	for _, v := range evs {
		if v.Type != "new_subdomain" && t.prefAllows(v) {
			kept = append(kept, v)
		}
	}
	if len(kept) == 0 {
		return
	}
	// All severity levels are grouped into one Telegram text message.
	msg := t.aggregateMessage(kept)
	if strings.TrimSpace(msg) != "" {
		t.tgSend(msg, nil)
	}
	for _, event := range kept {
		if event.Type == "js_changed" {
			if message := formatJSMessage(event); message != "" { t.tgSend(message, nil) }
		}
	}
	if doc := buildJSDoc(kept); doc != nil {
		t.tgSend("", doc)
	}
}

// ----------------------------------------------------------------------------- cleanup and slots
func trimTail(path string, maxBytes, keep int64) {
	i, e := os.Stat(path)
	if e != nil || i.Size() <= maxBytes {
		return
	}
	f, e := os.Open(path)
	if e != nil {
		return
	}
	_, _ = f.Seek(i.Size()-keep, io.SeekStart)
	b, _ := io.ReadAll(f)
	_ = f.Close()
	_ = os.Truncate(path, 0)
	if w, e := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0644); e == nil {
		_, _ = w.Write(b)
		_ = w.Close()
	}
}
func (t *T) cleanup() {
	ents, _ := os.ReadDir(t.C.Archive)
	var dirs []string
	for _, e := range ents {
		if e.IsDir() {
			dirs = append(dirs, e.Name())
		}
	}
	sort.Strings(dirs)
	for len(dirs) > t.C.Keep {
		_ = os.RemoveAll(filepath.Join(t.C.Archive, dirs[0]))
		dirs = dirs[1:]
	}
	// Apply the same explicit cycle retention to the dashboard histories.
	// Cumulative inventory and lifecycle metadata remain available separately.
	for _, name := range []string{"httpx_cycles", "dns_cycles"} {
		pruneCycles(filepath.Join(t.C.Live, name), t.C.Keep)
	}
	p := filepath.Join(t.C.Live, "events.jsonl")
	if i, e := os.Stat(p); e == nil && i.Size() > 3<<20 {
		ls := readLines(p)
		if len(ls) > 3000 {
			ls = ls[len(ls)-3000:]
		}
		writeLines(p, ls)
	}
	trimTail(filepath.Join(t.C.Live, "recon.log"), 4<<20, 512<<10)
}

func pruneCycles(path string, keep int) {
	if keep < 1 {
		keep = 1
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return
	}
	var dirs []string
	for _, entry := range entries {
		if entry.IsDir() {
			dirs = append(dirs, entry.Name())
		}
	}
	sort.Strings(dirs)
	for len(dirs) > keep {
		_ = os.RemoveAll(filepath.Join(path, dirs[0]))
		dirs = dirs[1:]
	}
}
func (t *T) emergencyClean() {
	logf("low disk space; emergency cleanup")
	_ = os.RemoveAll(t.C.Work)
	ents, _ := os.ReadDir(t.C.Archive)
	var dirs []string
	for _, e := range ents {
		if e.IsDir() {
			dirs = append(dirs, e.Name())
		}
	}
	sort.Strings(dirs)
	for len(dirs) > 1 {
		_ = os.RemoveAll(filepath.Join(t.C.Archive, dirs[0]))
		dirs = dirs[1:]
	}
	pruneOldest(filepath.Join(t.C.Known, "js"), 100<<20)
	pruneOldest(filepath.Join(t.C.Known, "outbox"), 5<<20)
}
func acquireSlot(base string, n int) (func(), error) {
	dir := filepath.Join(base, "locks")
	_ = os.MkdirAll(dir, 0755)
	if n < 1 {
		n = 1
	}
	for {
		for i := 0; i < n; i++ {
			f, e := os.OpenFile(filepath.Join(dir, fmt.Sprintf("slot-%d.lock", i)), os.O_CREATE|os.O_RDWR, 0644)
			if e != nil {
				continue
			}
			if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil {
				return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); _ = f.Close() }, nil
			}
			_ = f.Close()
		}
		select {
		case <-rootCtx.Done():
			return nil, rootCtx.Err()
		case <-time.After(5 * time.Second):
		}
	}
}

// ----------------------------------------------------------------------------- one cycle
func (t *T) preflight() error {
	for _, tool := range []string{"massdns", "httpx"} {
		if !have(tool) {
			return fmt.Errorf("required tool missing: %s", tool)
		}
	}
	out, _ := exec.Command("httpx", "-version").CombinedOutput()
	s := strings.ToLower(string(out))
	if !strings.Contains(s, "projectdiscovery") && !strings.Contains(s, "current version") {
		return fmt.Errorf("httpx is not ProjectDiscovery's version (check PATH)")
	}
	if freeMB(t.C.Base) < t.C.MinFreeMB {
		t.emergencyClean()
		if freeMB(t.C.Base) < t.C.MinFreeMB/2 {
			return fmt.Errorf("low disk space: %d MB free", freeMB(t.C.Base))
		}
	}
	return nil
}
func (t *T) runCycle() error {
	t.statusMu.Lock()
	t.prepareCycle()
	t.st.Started = time.Now().Unix()
	t.st.Error = ""
	t.st.NextRun = 0
	t.statusMu.Unlock()
	t.discoveryMu.Lock()
	t.discoveries = map[string]map[string]struct{}{}
	t.discoveryMu.Unlock()
	t.loadTCfg()
	t.statusMu.Lock()
	t.st.Wordlist = t.selectedWordlist()
	t.statusMu.Unlock()
	t.loadExclusions()
	exactOnly := t.isExact()
	if !t.st.Resumed { _ = os.RemoveAll(t.C.Work) }
	_ = os.MkdirAll(t.C.Work, 0755)
	completed := false
	defer func(){ if completed { _ = os.RemoveAll(t.C.Work) } }()
	L, K := t.C.Live, t.C.Known
	t.status("running", 0, "checking tools and disk")
	if e := t.preflight(); e != nil {
		return e
	}
	if e := ensureFile(t.C.Rs, "https://raw.githubusercontent.com/trickest/resolvers/main/resolvers.txt", 72*time.Hour); e != nil {
		return e
	}
	permsOn := !exactOnly && (t.tc.EnablePerms == nil || *t.tc.EnablePerms) && t.st.Wordlist != ""
	if permsOn && !fileExists(filepath.Join(t.C.WordlistDir, t.st.Wordlist+".txt")) { permsOn = false }
	permsOn = permsOn && have("dnsgen")
	wild := false
	if !exactOnly {
		wild = t.wildcard()
		if wild {
			permsOn = false
		}
	}
	var passive map[string]struct{}
	if exactOnly {
		passive = map[string]struct{}{t.C.Domain: {}}
	} else {
		t.status("running", 1, "collecting from passive sources")
		passive = t.passive()
	}
	t.recordDiscovery(t.C.Domain, "Scope")
	writeSet(filepath.Join(L, "all_subdomains.txt"), passive)
	t.status("queued", 2, "waiting for a free slot (server protection)")
	release, e := acquireSlot(t.C.Base, t.C.Slots)
	if e != nil {
		return e
	}
	released := false
	rel := func() {
		if !released {
			released = true
			release()
		}
	}
	defer rel()
	all := map[string]struct{}{}
	for k := range passive {
		if t.isInScope(k) {
			all[k] = struct{}{}
		}
	}
	// Retry previously discovered in-scope names even when a passive provider
	// omits them this cycle. This makes negative DNS observations meaningful.
	if !exactOnly {
		for _, host := range readLines(filepath.Join(K, "subdomains.txt")) {
			if t.isInScope(host) {
				all[host] = struct{}{}
			}
		}
		for host := range loadAssets(filepath.Join(L, "assets.json")) {
			if t.isInScope(host) {
				all[host] = struct{}{}
			}
		}
	}
	if permsOn {
		t.status("running", 2, "dnsgen round 1")
		for _, p := range t.dnsgen([]string{t.C.Domain}, true) {
			if t.isInScope(p) {
				all[p] = struct{}{}
				t.recordDiscovery(p, "DNSGen")
			}
		}
	}
	resolved := map[string]map[string]struct{}{}
	addRes := func(m map[string][]string) {
		for n, ips := range m {
			if !t.isInScope(n) {
				continue
			}
			if resolved[n] == nil {
				resolved[n] = map[string]struct{}{}
			}
			for _, ip := range ips {
				if net.ParseIP(ip) != nil {
					resolved[n][ip] = struct{}{}
				}
			}
		}
	}
	var r1 map[string][]string
	if exactOnly {
		t.status("running", 3, "resolving base domain")
		r1 = t.massdns([]string{t.C.Domain}, "m1")
		if len(r1) == 0 {
			ctx, cancel := context.WithTimeout(rootCtx, 10*time.Second)
			ips, x := (&net.Resolver{}).LookupHost(ctx, t.C.Domain)
			cancel()
			if x == nil {
				for _, ip := range ips {
					if p := net.ParseIP(ip); p != nil && p.To4() != nil {
						r1[t.C.Domain] = append(r1[t.C.Domain], ip)
					}
				}
			}
		}
	} else {
		t.status("running", 3, fmt.Sprintf("massdns on %d names", len(all)))
		r1 = t.massdns(keys(all), "m1")
	}
	addRes(r1)
	if permsOn && len(r1) > 0 {
		t.status("running", 4, "dnsgen + massdns round 2")
		var input []string
		for k := range r1 {
			input = append(input, k)
		}
		var cand []string
		for _, p := range t.dnsgen(input, false) {
			if _, ok := all[p]; !ok && t.isInScope(p) {
				cand = append(cand, p)
				all[p] = struct{}{}
				t.recordDiscovery(p, "DNSGen")
			}
		}
		addRes(t.massdns(cand, "m2"))
	}
	t.saveDNS(all, resolved)
	if len(resolved) == 0 {
		saveHTTPX(t, nil)
		retained := map[string]struct{}{}
		for _, h := range loadHostHistory(filepath.Join(t.C.Live, "httpx_results_all.json")) {
			if t.isInScope(h.Input) && h.Status > 0 {
				retained[h.Input] = struct{}{}
			}
		}
		var legacyDNSOnly []string
		for name, asset := range loadAssets(filepath.Join(t.C.Live, "assets.json")) {
			if asset.EverResolved {
				if _, hasService := retained[name]; !hasService {
					legacyDNSOnly = append(legacyDNSOnly, name)
				}
			}
		}
		t.compactDNSOnly(legacyDNSOnly, 0)
		// These files describe this cycle; historical inventory remains separate.
		for _, name := range []string{"final_resolved_subdomains.txt", "ips.txt", "cidrs.txt"} {
			writeLines(filepath.Join(L, name), nil)
		}
		t.cleanup()
		t.status("idle", -1, "no resolved in-scope subdomains this cycle")
		logf("no resolved in-scope subdomains this cycle")
		completed = true
		t.saveCycleState(false)
		return nil
	}
	names := make([]string, 0, len(resolved))
	for n := range resolved {
		if t.isInScope(n) {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	resFile := filepath.Join(t.C.Work, "resolved.txt")
	writeLines(resFile, names)
	t.status("running", 5, fmt.Sprintf("httpx on %d hosts", len(names)))
	hosts := t.probe(resFile)
	// Snapshot HTTPX on every run, including an empty result. Cumulative data is
	// updated atomically and sorted/de-duplicated for the panel.
	saveHTTPX(t, hosts)
	serviceNames := map[string]struct{}{}
	for _, h := range hosts {
		if t.isInScope(h.Input) && h.Status > 0 {
			serviceNames[h.Input] = struct{}{}
		}
	}
	retainedServiceNames := map[string]struct{}{}
	for _, h := range loadHostHistory(filepath.Join(t.C.Live, "httpx_results_all.json")) {
		if t.isInScope(h.Input) && h.Status > 0 {
			retainedServiceNames[h.Input] = struct{}{}
		}
	}
	var dnsOnly []string
	for _, name := range names {
		if _, ok := retainedServiceNames[name]; !ok {
			dnsOnly = append(dnsOnly, name)
			delete(resolved, name)
		}
	}
	dnsOnlyObserved := len(dnsOnly)
	// Migrate old DNS-only assets too, without inflating this cycle's counter.
	for name, asset := range loadAssets(filepath.Join(t.C.Live, "assets.json")) {
		if asset.EverResolved {
			if _, hasService := retainedServiceNames[name]; !hasService {
				dnsOnly = append(dnsOnly, name)
			}
		}
	}
	t.compactDNSOnly(dnsOnly, dnsOnlyObserved)
	names = keys(serviceNames)
	t.status("running", 6, "collecting IPs and ASN ranges")
	ips := map[string]struct{}{}
	for _, m := range resolved {
		for ip := range m {
			ips[ip] = struct{}{}
		}
	}
	for _, h := range hosts {
		if net.ParseIP(h.IP) != nil {
			ips[h.IP] = struct{}{}
		}
	}
	var nonCDN []string
	for ip := range ips {
		if !isCDN(ip) {
			nonCDN = append(nonCDN, ip)
		}
	}
	sort.Strings(nonCDN)
	var cidrs []string
	if have("asnmap") && len(nonCDN) > 0 {
		in := filepath.Join(t.C.Work, "ips.in")
		writeLines(in, nonCDN)
		cs := map[string]struct{}{}
		_ = t.stream(10*time.Minute, "asnmap", []string{"-i", in, "-silent", "-json"}, func(l string) {
			var r struct {
				R []string `json:"as_range"`
			}
			if json.Unmarshal([]byte(l), &r) == nil {
				for _, c := range r.R {
					cs[c] = struct{}{}
				}
			}
		})
		cidrs = keys(cs)
	}
	var jsEv []Event
	if (t.tc.EnableJS == nil || *t.tc.EnableJS) && len(hosts) > 0 && have("katana") {
		t.status("running", 7, "crawling for JavaScript files")
		jsEv = t.jsStage(hosts)
	}
	rel()
	t.status("running", 8, "comparing with previous state")
	complete := len(hosts) > 0
	subsPath := filepath.Join(K, "subdomains.txt")
	baseline := !fileExists(subsPath)
	knownSubs := readSet(subsPath)
	knownIPs := readSet(filepath.Join(K, "ips.txt"))
	knownSvc := readSet(filepath.Join(K, "services.txt"))
	knownTO := readSet(filepath.Join(K, "takeover.txt"))
	state := map[string]Rec{}
	if b, x := os.ReadFile(filepath.Join(K, "http_state.json")); x == nil {
		_ = json.Unmarshal(b, &state)
	}
	var newSubs, newIPs []string
	newSet := map[string]struct{}{}
	for _, n := range names {
		if _, ok := knownSubs[n]; !ok {
			newSubs = append(newSubs, n)
			newSet[n] = struct{}{}
		}
	}
	for ip := range ips {
		if _, ok := knownIPs[ip]; !ok {
			newIPs = append(newIPs, ip)
		}
	}
	sort.Strings(newIPs)
	byHost := map[string][]Host{}
	for _, h := range hosts {
		byHost[h.Input] = append(byHost[h.Input], h)
	}
	var evs []Event
	valid := complete && !wild
	if valid {
		add := func(sev, typ, title, target, detail string) {
			evs = append(evs, Event{Sev: sev, Type: typ, Title: title, Target: target, Detail: detail})
		}
		for _, h := range hosts {
			c := strings.ToLower(strings.Join(h.CNAME, " "))
			for _, sig := range toSigs {
				if strings.Contains(c, sig) && h.Status == 404 {
					if _, ok := knownTO[h.Input]; !ok {
						knownTO[h.Input] = struct{}{}
						add("HIGH", "takeover", "Possible Subdomain Takeover", h.URL, "CNAME  "+strings.Join(h.CNAME, ", ")+"\n"+hostDetail(h))
					}
					break
				}
			}
		}
		if !baseline {
			for _, n := range newSubs {
				if hs := byHost[n]; len(hs) > 0 {
					add("CRITICAL", "new_asset", "New Asset Discovered", hs[0].URL, hostDetail(hs[0]))
				}
			}
			var ni []string
			for _, ip := range newIPs {
				if !isCDN(ip) {
					ni = append(ni, ip)
				}
			}
			if len(ni) > 0 {
				show := ni
				if len(show) > 30 {
					show = show[:30]
				}
				add("HIGH", "new_ip", fmt.Sprintf("New IP Addresses (%d)", len(ni)), ni[0], strings.Join(show, "\n"))
			}
			for _, h := range hosts {
				k := h.Input + "|" + h.Port + "|" + h.Scheme
				if _, isNew := newSet[h.Input]; isNew {
					continue
				}
				if _, ok := knownSvc[k]; !ok && h.Status > 0 {
					add("HIGH", "new_service", "New HTTP Service", h.URL, hostDetail(h))
					continue
				}
				if o, ok := state[k]; ok {
					score, lines := compareHTTP(o, Rec{h.URL, h.Status, h.Title, h.CL, h.Tech, h.IP})
					if score > 0 {
						sev := map[int]string{1: "LOW", 2: "MEDIUM", 3: "HIGH"}[score]
						if score >= 4 {
							sev = "CRITICAL"
						}
						add(sev, "http_change", "HTTP Meaningful Change", h.URL, strings.Join(lines, "\n"))
					}
				}
			}
			evs = append(evs, jsEv...)
		}
		for _, n := range names {
			knownSubs[n] = struct{}{}
		}
		for ip := range ips {
			knownIPs[ip] = struct{}{}
		}
		for _, h := range hosts {
			if h.Status > 0 {
				knownSvc[h.Input+"|"+h.Port+"|"+h.Scheme] = struct{}{}
			}
			state[h.Input+"|"+h.Port+"|"+h.Scheme] = Rec{h.URL, h.Status, h.Title, h.CL, h.Tech, h.IP}
		}
		writeSet(subsPath, knownSubs)
		writeSet(filepath.Join(K, "ips.txt"), knownIPs)
		writeSet(filepath.Join(K, "services.txt"), knownSvc)
		writeSet(filepath.Join(K, "takeover.txt"), knownTO)
		sb, _ := json.Marshal(state)
		_ = writeAtomic(filepath.Join(K, "http_state.json"), sb)
	}
	if complete {
		writeLines(filepath.Join(L, "final_resolved_subdomains.txt"), names)
		writeLines(filepath.Join(L, "ips.txt"), keys(ips))
		writeLines(filepath.Join(L, "cidrs.txt"), cidrs)
		ad := filepath.Join(t.C.Archive, t.runID)
		_ = os.MkdirAll(ad, 0755)
		for _, f := range []string{"final_resolved_subdomains.txt", "ips.txt", "cidrs.txt"} {
			if b, x := os.ReadFile(filepath.Join(L, f)); x == nil {
				_ = writeAtomic(filepath.Join(ad, f), b)
			}
		}
		writeLines(filepath.Join(ad, "new_subdomains_diff.txt"), newSubs)
		writeLines(filepath.Join(ad, "new_ips_diff.txt"), newIPs)
	} else {
		writeLines(filepath.Join(L, "cidrs.txt"), cidrs)
	}
	t.flushOutbox()
	if valid && baseline {
		t.tgSend(fmt.Sprintf("%s <b>Baseline created</b>\n\n🏢 %s / %s\n%d subdomains, %d live services, %d IPs.\nChange alerts start next cycle.", severityIcon["INFO"], html.EscapeString(t.C.Company), html.EscapeString(t.C.Scope), len(names), len(hosts), len(ips)), nil)
	}
	t.deliver(evs)
	t.status("running", 9, "cleaning up")
	t.cleanup()
	if !complete {
		t.status("idle", -1, "no live HTTP services found")
		logf("no live HTTP services found")
	}
	completed = true
	t.saveCycleState(false)
	return nil
}

// ----------------------------------------------------------------------------- configuration and main
func loadEnvFile(path string) {
	b, e := os.ReadFile(path)
	if e != nil {
		return
	}
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimPrefix(strings.TrimSpace(l), "export ")
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		k = strings.TrimSpace(k)
		if ok && k != "" && os.Getenv(k) == "" {
			os.Setenv(k, strings.Trim(strings.TrimSpace(v), `"'`))
		}
	}
}
func normalizeScopeInput(scope string) (string, error) {
	v := strings.Trim(strings.ToLower(strings.TrimSpace(scope)), `"'`)
	v = strings.NewReplacer("。", ".", "．", ".", "｡", ".").Replace(v)
	if i := strings.Index(v, "://"); i >= 0 {
		v = v[i+3:]
	}
	v = strings.TrimPrefix(v, "//")
	if i := strings.IndexAny(v, "/?#"); i >= 0 {
		v = v[:i]
	}
	if strings.Contains(v, "@") {
		return "", fmt.Errorf("credentials are not valid in a scope")
	}
	if regexp.MustCompile(`:[0-9]{1,5}$`).MatchString(v) && strings.Count(v, ":") == 1 {
		v = v[:strings.LastIndex(v, ":")]
	}
	v = strings.TrimSuffix(strings.TrimSpace(v), ".")
	if strings.HasPrefix(v, ".") {
		v = "*" + v
	}
	if strings.HasPrefix(v, "*") && !strings.HasPrefix(v, "*.") && strings.Contains(v[1:], ".") {
		v = "*." + v[1:]
	}
	if v == "" {
		return "", fmt.Errorf("scope is empty")
	}
	return v, nil
}
func scopeRegex(scope string) (*regexp.Regexp, error) {
	normalized, err := normalizeScopeInput(scope)
	if err != nil {
		return nil, err
	}
	scope = normalized
	parts := strings.Split(strings.ToLower(scope), ".")
	var out []string
	for _, p := range parts {
		if p == "*" {
			out = append(out, `(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?`)
			continue
		}
		if p == "" || len(p) > 63 || !regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$`).MatchString(p) {
			return nil, fmt.Errorf("invalid scope label: %s", p)
		}
		out = append(out, regexp.QuoteMeta(p))
	}
	if len(out) < 2 {
		return nil, fmt.Errorf("scope must be a domain")
	}
	return regexp.Compile(`^` + strings.Join(out, `\.`) + `$`)
}
func run() int {
	if len(os.Args) < 3 {
		fmt.Println("usage: recon_engine <company> <scope>")
		return 1
	}
	company := os.Args[1]
	scopeArg, normalizeErr := normalizeScopeInput(os.Args[2])
	if !reName.MatchString(company) {
		return 1
	}
	if normalizeErr != nil {
		fmt.Fprintln(os.Stderr, normalizeErr)
		return 1
	}
	scopeRx, e := scopeRegex(scopeArg)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		return 1
	}
	safeName := strings.ReplaceAll(scopeArg, "*", "WILDCARD")
	rootDomain := scopeArg
	if strings.Contains(scopeArg, "*") {
		parts := strings.Split(scopeArg, ".")
		idx := 0
		for i, p := range parts {
			if p == "*" {
				idx = i
				break
			}
		}
		rootDomain = strings.Join(parts[idx+1:], ".")
	}
	home, e := os.UserHomeDir()
	if e != nil {
		return 1
	}
	loadEnvFile(filepath.Join(home, ".recon_env"))
	os.Setenv("PATH", os.Getenv("PATH")+":"+"/usr/local/bin:"+home+"/go/bin:"+home+"/.local/bin")
	runtime.GOMAXPROCS(envInt("RECON_MAX_PROCS", 2))
	debug.SetMemoryLimit(int64(envInt("RECON_MEMORY_MB", 768)) << 20)
	base := os.Getenv("RECON_BASE")
	if base == "" {
		base = filepath.Join(home, "recon")
	}
	cfg := Cfg{Company: company, Domain: rootDomain, Scope: scopeArg, Base: base, Live: filepath.Join(base, "result", company, safeName), Work: filepath.Join(base, "work", company, safeName), Known: filepath.Join(base, "known", company, safeName), Archive: filepath.Join(base, "archive", company, safeName), Token: os.Getenv("TELEGRAM_BOT_TOKEN"), ChatID: os.Getenv("CHAT_ID"), PanelURL: os.Getenv("PANEL_URL"), GHToken: os.Getenv("GITHUB_TOKEN"), PDCPKey: os.Getenv("PDCP_API_KEY"), Ports: "80,443,8080,8443,8000,8008,8888,9000,9443,3000,5000,7001,9090", Perms: envInt("RECON_PERMS", 300000), Slots: envInt("RECON_SLOTS", 2), Keep: envInt("ARCHIVE_KEEP", 5), Threads: envInt("HTTPX_THREADS", 20), Rate: envInt("HTTPX_RATE", 50), MassRate: envInt("MASSDNS_RATE", 300), MaxMsgs: envInt("TG_MAX_MSGS", 30), Interval: time.Duration(envInt("RECON_INTERVAL_MIN", 60)) * time.Minute, MinFreeMB: uint64(envInt("DISK_MIN_FREE_MB", 1024)), WordlistDir: filepath.Join(base, "wordlists"), Rs: filepath.Join(base, "resolvers.txt")}
	for _, d := range []string{cfg.Live, cfg.Known, cfg.Archive, cfg.Work} {
		if e := os.MkdirAll(d, 0755); e != nil {
			return 1
		}
	}
	lock, e := os.OpenFile(filepath.Join(cfg.Live, "engine.lock"), os.O_CREATE|os.O_RDWR, 0644)
	if e != nil {
		return 1
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return 1
	}
	pidFile := filepath.Join(cfg.Live, "engine.pid")
	_ = os.WriteFile(pidFile, []byte(strconv.Itoa(os.Getpid())), 0644)
	defer os.Remove(pidFile)
	rootCtx, rootCancel = context.WithCancel(context.Background())
	defer rootCancel()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sig)
	go func() {
		select {
		case <-sig:
			rootCancel()
		case <-rootCtx.Done():
		}
	}()
	// Discovery extracts candidates, but every candidate is checked against this
	// compiled label-aware scope expression before it reaches DNS/HTTPX/crawling.
	reFind := regexp.MustCompile(`[a-z0-9._-]*` + regexp.QuoteMeta(rootDomain))
	t := &T{C: cfg, reScope: scopeRx, reFind: reFind}
	go t.heartbeat()
	t.status("starting", -1, "engine initialized; preparing first cycle")
	failures := 0
	for {
		e := t.runCycle()
		if rootCtx.Err() != nil {
			t.status("stopped", -1, "stopped by user")
			return 0
		}
		wait := t.interval()
		if e != nil {
			failures++
			backoff := time.Duration(1<<imin(failures, 6)) * time.Minute
			if backoff > wait {
				wait = backoff
			}
		} else {
			failures = 0
		}
		next := time.Now().Add(wait)
		t.statusMu.Lock()
		t.st.NextRun = next.Unix()
		if e != nil {
			t.st.Error = e.Error()
		} else {
			t.st.Error = ""
		}
		t.statusMu.Unlock()
		if e != nil {
			t.status("error", -1, "last cycle failed, will retry")
		} else {
			t.status("sleeping", -1, "waiting for the next cycle")
		}
		if os.Getenv("RECON_ONCE") != "" {
			return 0
		}
		select {
		case <-rootCtx.Done():
			t.status("stopped", -1, "stopped by user")
			return 0
		case <-time.After(time.Until(next)):
		}
	}
}
func main() { os.Exit(run()) }
