package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestCompareHTTPIgnoresIPRotation(t *testing.T) {
	for _, addresses := range [][2]string{
		{"34.208.8.81", "54.184.41.43"},
		{"192.0.2.1", "198.51.100.4"},
		{"10.0.0.1", "10.0.0.2"},
		{"104.16.0.1", "192.0.2.1"},
		{"", "198.51.100.4"},
	} {
		old := Rec{Status: 403, Title: "403 Forbidden", CL: 118, Tech: []string{"Amazon ELB"}, IP: addresses[0]}
		next := old
		next.IP = addresses[1]
		score, detail := compareHTTP(old, next)
		if score != 0 {
			t.Errorf("IP-only %q -> %q scored %d: %v", addresses[0], addresses[1], score, detail)
		}
	}
}

func TestCompareHTTPRealChanges(t *testing.T) {
	old := Rec{Status: 403, Title: "403 Forbidden", CL: 118, Tech: []string{"Amazon ELB"}, IP: "192.0.2.1"}
	cases := []struct {
		name   string
		change func(*Rec)
		score  int
		detail string
	}{
		{"status class", func(r *Rec) { r.Status = 200 }, 1, "403 -> 200"},
		{"same-class status", func(r *Rec) { r.Status = 404 }, 1, "403 -> 404"},
		{"title", func(r *Rec) { r.Title = "Welcome to the new portal" }, 2, "Title"},
		{"size", func(r *Rec) { r.CL = 1000 }, 1, "Content size"},
		{"technology", func(r *Rec) { r.Tech = []string{"nginx"} }, 1, "Tech"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			next := old
			next.IP = "198.51.100.7"
			tc.change(&next)
			score, detail := compareHTTP(old, next)
			joined := strings.Join(detail, "\n")
			if score != tc.score || !strings.Contains(joined, tc.detail) || !strings.Contains(joined, "192.0.2.1 -> 198.51.100.7") {
				t.Fatalf("score %d, detail %q", score, joined)
			}
		})
	}
	reordered := old
	reordered.Tech = []string{"Amazon ELB", "Amazon ELB"}
	if score, _ := compareHTTP(old, reordered); score != 0 {
		t.Fatalf("repeated technology must not trigger: %d", score)
	}
}

func testEngine(t *testing.T) *T {
	t.Helper()
	dir := t.TempDir()
	return &T{
		C:       Cfg{Live: filepath.Join(dir, "result"), Archive: filepath.Join(dir, "archive"), Keep: 2},
		reScope: regexp.MustCompile(`^(?:[a-z0-9-]+\.)*example\.com$`),
		runID:   "2026-11-12_10-00-00",
	}
}

func TestScopeInputNormalization(t *testing.T) {
	cases := map[string]string{
		"asana.biz":                    "asana.biz",
		"*.asana.biz":                  "*.asana.biz",
		"*asana.biz":                   "*.asana.biz",
		".asana.biz":                   "*.asana.biz",
		"HTTPS://ASANA.BIZ/path?q=1":   "asana.biz",
		"https://*.asana.biz/":         "*.asana.biz",
		"asana.biz:443":                "asana.biz",
		"asana.biz.":                   "asana.biz",
	}
	for raw, want := range cases {
		got, err := normalizeScopeInput(raw)
		if err != nil || got != want {
			t.Fatalf("normalizeScopeInput(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
	rx, err := scopeRegex("*asana.biz")
	if err != nil || !rx.MatchString("app.asana.biz") || rx.MatchString("evilasana.biz") {
		t.Fatalf("shorthand wildcard compiled incorrectly: %v", err)
	}
}

func TestParseHTTPXBoundedSnapshot(t *testing.T) {
	engine := testEngine(t)
	raw := map[string]interface{}{
		"input": "portal.example.com:80",
		"url":   "https://redirect.other.test/landing",
		"port":  "80", "status_code": 403,
		"title": "403 Forbidden", "content_length": 40000,
		"timestamp": "2026-11-12T19:05:02Z", "cdn_name": "aws",
		"a":      []string{"192.0.2.3", "192.0.2.4"},
		"header": map[string]interface{}{"server": "awselb/2.0", "set_cookie": []string{"a=b", "c=d"}},
		"body":   strings.Repeat("界", maxSnapshotBody),
	}
	data, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	host, ok := engine.parseHTTPXRecord(data, 100)
	if !ok {
		t.Fatal("valid HTTPX record rejected")
	}
	if host.URL != "http://portal.example.com" || host.Input != "portal.example.com" || host.Scheme != "http" || host.Port != "80" {
		t.Fatalf("original host/protocol not retained: %+v", host)
	}
	if host.ScannedAt != 1794510302 || host.CDNName != "aws" || host.IP != "192.0.2.3" {
		t.Fatalf("snapshot metadata incorrect: %+v", host)
	}
	if len(host.Body) > maxSnapshotBody || !utf8.ValidString(host.Body) || !host.BodyTruncated {
		t.Fatalf("unbounded/invalid preview: %d bytes, truncated %v", len(host.Body), host.BodyTruncated)
	}
	if host.Headers["server"] != "awselb/2.0" || host.Headers["set_cookie"] != "a=b, c=d" {
		t.Fatalf("headers lost: %+v", host.Headers)
	}
	raw["input"] = "outside.test"
	data, _ = json.Marshal(raw)
	if _, ok := engine.parseHTTPXRecord(data, 100); ok {
		t.Fatal("out-of-scope original input accepted")
	}
	raw["input"] = "https://portal.example.com"
	raw["url"] = "https://portal.example.com"
	raw["port"] = nil
	raw["timestamp"] = ""
	raw["body"] = "<html>ok</html>"
	data, _ = json.Marshal(raw)
	host, ok = engine.parseHTTPXRecord(data, 100)
	if !ok || host.ScannedAt != 100 || host.BodyTruncated || host.Port != "443" {
		t.Fatalf("fallback metadata incorrect: %+v, accepted %v", host, ok)
	}
}

func TestSnapshotHeadersBounded(t *testing.T) {
	headers := snapshotHeaders(map[string]interface{}{"a": strings.Repeat("x", 100000), "z": "later"})
	total := 0
	for key, value := range headers {
		total += len(key) + len(value)
	}
	if total > 64<<10 {
		t.Fatalf("headers use %d bytes", total)
	}
}

func TestSaveHTTPXWritesBoundedDashboardSummary(t *testing.T) {
	engine := testEngine(t)
	hosts := []Host{
		{Input: "a.example.com", URL: "https://a.example.com", Scheme: "https", Port: "443", Status: 200, ScannedAt: 100},
		{Input: "a.example.com", URL: "http://a.example.com", Scheme: "http", Port: "80", Status: 302, ScannedAt: 110},
		{Input: "b.example.com", URL: "https://b.example.com", Scheme: "https", Port: "443", Status: 503, ScannedAt: 120},
	}
	saveHTTPX(engine, hosts)
	var summary struct {
		Subdomains   int            `json:"subdomains"`
		Services     int            `json:"services"`
		Statuses     map[string]int `json:"statuses"`
		LastActivity int64          `json:"last_activity"`
	}
	data, err := os.ReadFile(filepath.Join(engine.C.Live, "http_summary.json"))
	if err != nil || json.Unmarshal(data, &summary) != nil {
		t.Fatalf("summary missing or invalid: %v", err)
	}
	if summary.Subdomains != 2 || summary.Services != 3 || summary.Statuses["2xx"] != 1 || summary.Statuses["3xx"] != 1 || summary.Statuses["5xx"] != 1 || summary.LastActivity != 120 {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	if got := len(readLines(filepath.Join(engine.C.Live, "httpx_index.jsonl"))); got != 3 {
		t.Fatalf("streaming index contains %d rows", got)
	}
}

func TestDNSHistoryAndLifecycle(t *testing.T) {
	engine := testEngine(t)
	attempted := map[string]struct{}{"portal.example.com": {}, "gone.example.com": {}, "outside.test": {}}
	resolved := map[string]map[string]struct{}{
		"portal.example.com": {"192.0.2.2": {}, "192.0.2.1": {}, "invalid": {}, "2001:0db8::1": {}, "2001:db8::1": {}},
	}
	engine.recordDiscovery("portal.example.com", "subfinder")
	engine.recordDiscovery("portal.example.com", "crt.sh")
	engine.saveDNS(attempted, resolved)
	path := filepath.Join(engine.C.Live, "dns_cycles", engine.runID, "dns.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rows []DNSRecord
	if err := json.Unmarshal(data, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].Host != "gone.example.com" || rows[0].Resolved || rows[0].IPs == nil {
		t.Fatalf("negative/scope observations incorrect: %+v", rows)
	}
	if !reflect.DeepEqual(rows[1].IPs, []string{"192.0.2.1", "192.0.2.2", "2001:db8::1"}) {
		t.Fatalf("IPs not normalized and deduplicated: %v", rows[1].IPs)
	}
	assets := loadAssets(filepath.Join(engine.C.Live, "assets.json"))
	initial := assets["portal.example.com"]
	if !initial.EverResolved || initial.FirstResolved == 0 || len(initial.Sources) != 2 || initial.Sources[0].Name != "crt.sh" {
		t.Fatalf("lifecycle incorrect: %+v", initial)
	}
	initial.LastSeen = 100
	assets["portal.example.com"] = initial
	data, _ = json.Marshal(assets)
	if err := writeAtomic(filepath.Join(engine.C.Live, "assets.json"), data); err != nil {
		t.Fatal(err)
	}
	engine.runID = "2026-11-12_11-00-00"
	engine.discoveries = nil
	engine.saveDNS(attempted, nil)
	later := loadAssets(filepath.Join(engine.C.Live, "assets.json"))["portal.example.com"]
	if later.FirstSeen != initial.FirstSeen || later.FirstResolved != initial.FirstResolved || later.LastSeen != 100 || !later.EverResolved || !reflect.DeepEqual(later.Sources, initial.Sources) {
		t.Fatalf("negative cycle changed historical lifecycle: %+v -> %+v", initial, later)
	}
	data, _ = os.ReadFile(filepath.Join(engine.C.Live, "dns.json"))
	_ = json.Unmarshal(data, &rows)
	if len(rows) != 2 || rows[1].Resolved {
		t.Fatalf("empty cycle retained stale positive: %+v", rows)
	}
}

func TestDNSOnlyCompactionKeepsCountsNotNames(t *testing.T) {
	engine := testEngine(t)
	engine.runID = "2026-11-12_10-00-00"
	attempted := map[string]struct{}{"web.example.com": {}, "dns-only.example.com": {}}
	resolved := map[string]map[string]struct{}{
		"web.example.com":      {"192.0.2.10": {}},
		"dns-only.example.com": {"192.0.2.20": {}},
	}
	engine.saveDNS(attempted, resolved)
	writeLines(filepath.Join(engine.C.Live, "all_subdomains.txt"), []string{"web.example.com", "dns-only.example.com"})
	engine.compactDNSOnly([]string{"dns-only.example.com"}, 1)
	engine.compactDNSOnly([]string{"dns-only.example.com"}, 1) // same run must not double count

	var stats DNSOnlyStats
	data, err := os.ReadFile(filepath.Join(engine.C.Live, "dns_only_stats.json"))
	if err != nil || json.Unmarshal(data, &stats) != nil {
		t.Fatalf("cannot read DNS-only stats: %v", err)
	}
	if stats.TotalObservations != 1 || stats.LastCycleCount != 1 {
		t.Fatalf("unexpected DNS-only stats: %+v", stats)
	}
	if _, exists := loadAssets(filepath.Join(engine.C.Live, "assets.json"))["dns-only.example.com"]; exists {
		t.Fatal("DNS-only hostname remained in assets")
	}
	data, _ = os.ReadFile(filepath.Join(engine.C.Live, "dns.json"))
	var rows []DNSRecord
	_ = json.Unmarshal(data, &rows)
	if len(rows) != 1 || rows[0].Host != "web.example.com" {
		t.Fatalf("DNS-only hostname remained in DNS rows: %+v", rows)
	}
	if got := readLines(filepath.Join(engine.C.Live, "all_subdomains.txt")); !reflect.DeepEqual(got, []string{"web.example.com"}) {
		t.Fatalf("DNS-only hostname remained in inventory: %v", got)
	}
}

func TestCycleRetention(t *testing.T) {
	engine := testEngine(t)
	for _, root := range []string{engine.C.Archive, filepath.Join(engine.C.Live, "httpx_cycles"), filepath.Join(engine.C.Live, "dns_cycles")} {
		for _, name := range []string{"2026-11-12_10-00-00", "2026-11-12_11-00-00", "2026-11-12_12-00-00"} {
			if err := os.MkdirAll(filepath.Join(root, name), 0755); err != nil {
				t.Fatal(err)
			}
		}
	}
	engine.cleanup()
	for _, root := range []string{engine.C.Archive, filepath.Join(engine.C.Live, "httpx_cycles"), filepath.Join(engine.C.Live, "dns_cycles")} {
		entries, err := os.ReadDir(root)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 2 || entries[0].Name() != "2026-11-12_11-00-00" {
			t.Fatalf("incorrect retained cycles in %s: %v", root, entries)
		}
	}
}

func TestHTTPServiceLifecycleSurvivesPruningAndEmptyCycle(t *testing.T) {
	engine := testEngine(t)
	host := Host{Input: "portal.example.com", URL: "http://portal.example.com", Port: "80", Scheme: "http", Status: 403, ScannedAt: 100}
	saveHTTPX(engine, []Host{host})
	engine.runID = "2026-11-12_11-00-00"
	host.ScannedAt = 200
	host.IP = "198.51.100.2"
	saveHTTPX(engine, []Host{host})
	pruneCycles(filepath.Join(engine.C.Live, "httpx_cycles"), 1)
	pruneCycles(engine.C.Archive, 1)
	engine.runID = "2026-11-12_12-00-00"
	saveHTTPX(engine, nil)
	latest, err := os.ReadFile(filepath.Join(engine.C.Live, "httpx_results.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(latest)) != "[]" {
		t.Fatalf("empty snapshot is not an array: %s", latest)
	}
	stored := loadHostHistory(filepath.Join(engine.C.Live, "httpx_results_all.json"))[hostKey(host)]
	if stored.FirstSeen != 100 || stored.LastSeen != 200 || stored.IP != "198.51.100.2" {
		t.Fatalf("historical service lost after empty cycle: %+v", stored)
	}
	engine.runID = "2026-11-12_13-00-00"
	host.ScannedAt = 300
	saveHTTPX(engine, []Host{host})
	stored = loadHostHistory(filepath.Join(engine.C.Live, "httpx_results_all.json"))[hostKey(host)]
	if stored.FirstSeen != 100 || stored.LastSeen != 300 {
		t.Fatalf("service lifecycle reset: %+v", stored)
	}
}

func TestHTTPServiceLifecycleMigratesRetainedObservation(t *testing.T) {
	engine := testEngine(t)
	host := Host{Input: "portal.example.com", URL: "http://portal.example.com", Port: "80", Scheme: "http", Status: 403}
	legacy, _ := json.Marshal([]Host{host})
	if err := writeAtomic(filepath.Join(engine.C.Live, "httpx_cycles", "2026-11-10_10-00-00", "httpx_results.json"), legacy); err != nil {
		t.Fatal(err)
	}
	host.ScannedAt = 1794510302
	saveHTTPX(engine, []Host{host})
	stored := loadHostHistory(filepath.Join(engine.C.Live, "httpx_results_all.json"))[hostKey(host)]
	if stored.FirstSeen == 0 || stored.FirstSeen >= host.ScannedAt || stored.LastSeen != host.ScannedAt {
		t.Fatalf("legacy retained first_seen not migrated: %+v", stored)
	}
}

func TestCapturedEmptyResponseSurvivesJSON(t *testing.T) {
	engine := testEngine(t)
	host, ok := engine.parseHTTPXRecord([]byte(`{"input":"portal.example.com:80","port":"80","status_code":204,"content_length":0}`), 100)
	if !ok {
		t.Fatal("valid empty response rejected")
	}
	encoded, err := json.Marshal(host)
	if err != nil {
		t.Fatal(err)
	}
	var stored map[string]interface{}
	if err := json.Unmarshal(encoded, &stored); err != nil {
		t.Fatal(err)
	}
	if stored["response_captured"] != true || host.Body != "" || host.BodyTruncated {
		t.Fatalf("empty captured response lost: %s", encoded)
	}
	legacy := Host{Input: "portal.example.com", Status: 204}
	encoded, _ = json.Marshal(legacy)
	if strings.Contains(string(encoded), "response_captured") {
		t.Fatalf("legacy response incorrectly marked captured: %s", encoded)
	}
}
