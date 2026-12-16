package bantasy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

type handlerFixture struct {
	b      *Bantasy
	path   string
	clock  *fakeClock
	logs   interface{ String() string }
	passed int
}

func newFixture(t *testing.T, rules string, configure func(*Config)) *handlerFixture {
	t.Helper()

	f := &handlerFixture{clock: &fakeClock{t: t0}, logs: captureLog(t)}

	f.path = tempPath(t, "rules.jsonl")
	writeFile(t, f.path, rules)

	cfg := CreateConfig()
	cfg.Files = []string{f.path}

	if configure != nil {
		configure(cfg)
	}

	next := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		f.passed++
		rw.WriteHeader(http.StatusOK)
	})

	b, err := newBantasy(next, cfg, "test", f.clock.now)
	if err != nil {
		t.Fatal(err)
	}

	f.b = b

	return f
}

// serve sends a request and returns the response status.
func (f *handlerFixture) serve(remote, uri string, header map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "http://example.com"+uri, nil)
	req.RemoteAddr = remote

	for k, v := range header {
		req.Header.Set(k, v)
	}

	rec := httptest.NewRecorder()
	f.b.ServeHTTP(rec, req)

	return rec
}

// logEvents returns the log lines with the given event field.
func logEvents(t *testing.T, logs, event string) []map[string]any {
	t.Helper()

	var out []map[string]any

	for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
		if line == "" {
			continue
		}

		ev := map[string]any{}
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("log line is not JSON: %q", line)
		}

		if ev["event.name"] == event {
			out = append(out, ev)
		}
	}

	return out
}

func TestServeBlockAndPass(t *testing.T) {
	f := newFixture(t, `{"id":"repo:php","kind":"path","match":"\\.php","reason":"PHP scanner","cause":"sig:1"}`+"\n",
		func(c *Config) {
			c.StatusCode = http.StatusTeapot
			c.Body = "go away"
		})

	rec := f.serve("192.0.2.1:1234", "/index.php?sig=abc&x=1", nil)

	if rec.Code != http.StatusTeapot || rec.Body.String() != "go away" {
		t.Errorf("block response = %d %q", rec.Code, rec.Body.String())
	}

	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("block Cache-Control = %q, want no-store", cc)
	}

	if f.passed != 0 {
		t.Error("a blocked request reached next")
	}

	rec = f.serve("192.0.2.1:1234", "/index.html", nil)
	if rec.Code != http.StatusOK || f.passed != 1 {
		t.Errorf("clean request: code %d, passed %d", rec.Code, f.passed)
	}

	if cc := rec.Header().Get("Cache-Control"); cc != "" {
		t.Errorf("passed Cache-Control = %q, want none", cc)
	}

	blocks := logEvents(t, f.logs.String(), "bantasy.block")
	if len(blocks) != 1 {
		t.Fatalf("want 1 block log line, got %d: %s", len(blocks), f.logs)
	}

	want := map[string]any{
		"event.name": "bantasy.block", "otel.scope.name": "bantasy", "bantasy.middleware": "test",
		"bantasy.rule.id": "repo:php", "bantasy.cause": "sig:1", "bantasy.rule.kind": "path",
		"bantasy.rule.match": `\.php`, "bantasy.action": "block", "client.address": "192.0.2.1",
		"url.path": "/index.php", "url.query": "sig=REDACTED&x=1", "bantasy.rule.reason": "PHP scanner",
	}
	if !reflect.DeepEqual(blocks[0], want) {
		t.Errorf("block line:\n got %v\nwant %v", blocks[0], want)
	}
}

func TestServeDefaultResponse(t *testing.T) {
	f := newFixture(t, `{"kind":"ip","match":"192.0.2.1"}`+"\n", func(c *Config) { c.LogBlocks = false })

	rec := f.serve("192.0.2.1:1", "/", nil)
	if rec.Code != http.StatusForbidden || rec.Body.Len() != 0 {
		t.Errorf("default block = %d %q, want 403 and no body", rec.Code, rec.Body.String())
	}

	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("default block Cache-Control = %q, want no-store", cc)
	}

	if len(logEvents(t, f.logs.String(), "bantasy.block")) != 0 {
		t.Error("logBlocks false still logged a block")
	}
}

func TestServeTrapBan(t *testing.T) {
	f := newFixture(t, `{"id":"repo:admin-probe","kind":"path","match":"^/wp-admin","action":"ban-ip","banSeconds":60}
{"id":"repo:office","kind":"ip","match":"198.51.100.0/24","action":"allow"}
{"id":"ops:ban","kind":"ip","match":"192.0.2.5"}
`, nil)

	if rec := f.serve("192.0.2.1:1", "/wp-admin/?x=1", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("trap path: code %d, want 403", rec.Code)
	}

	if rec := f.serve("192.0.2.1:1", "/", nil); rec.Code != http.StatusForbidden {
		t.Errorf("clean path after trap: code %d, want 403", rec.Code)
	}

	if rec := f.serve("192.0.2.2:1", "/", nil); rec.Code != http.StatusOK {
		t.Errorf("other IP: code %d, want 200", rec.Code)
	}

	f.clock.advance(60 * time.Second)

	if rec := f.serve("192.0.2.1:1", "/", nil); rec.Code != http.StatusOK {
		t.Errorf("after banSeconds: code %d, want 200", rec.Code)
	}

	// An ip rule sets no trap ban.
	f.serve("192.0.2.5:1", "/wp-admin/", nil)
	f.serve("192.0.2.5:1", "/", nil)

	// An allowed IP is never trap-banned.
	if rec := f.serve("198.51.100.7:1", "/wp-admin/", nil); rec.Code != http.StatusOK {
		t.Errorf("allowed IP on trap path: code %d, want 200", rec.Code)
	}

	traps := logEvents(t, f.logs.String(), "bantasy.trap")
	if len(traps) != 1 {
		t.Fatalf("want 1 trap line, got %d: %s", len(traps), f.logs)
	}

	wantTrap := map[string]any{
		"event.name": "bantasy.trap", "otel.scope.name": "bantasy", "bantasy.middleware": "test",
		"client.address": "192.0.2.1", "url.path": "/wp-admin/", "url.query": "x=1",
		"bantasy.rule.id": "repo:admin-probe", "bantasy.ban.seconds": float64(60),
		"bantasy.ban.expires": "2026-11-15T03:01:00Z",
	}
	if !reflect.DeepEqual(traps[0], wantTrap) {
		t.Errorf("trap line:\n got %v\nwant %v", traps[0], wantTrap)
	}

	blocks := logEvents(t, f.logs.String(), "bantasy.block")

	got := make([]string, 0, len(blocks))
	for _, b := range blocks {
		got = append(got, fmt.Sprintf("%v %v %v", b["bantasy.action"], b["bantasy.rule.id"], b["bantasy.cause"]))
	}

	want := []string{
		"ban-ip repo:admin-probe <nil>",
		"trap-ban <nil> repo:admin-probe",
		"block ops:ban <nil>",
		"block ops:ban <nil>",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("block lines:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestServePardon(t *testing.T) {
	// The trap rule's ban is shorter than the first ban, so add alone would
	// keep the old entry.
	f := newFixture(t, `{"id":"bad-bot","kind":"user-agent","match":"BadBot","action":"ban-ip"}
{"id":"short-bot","kind":"user-agent","match":"ShortBot","action":"ban-ip","banSeconds":60}
`, nil)
	ip := netip.MustParseAddr("192.0.2.1")

	if rec := f.serve("192.0.2.1:1", "/", map[string]string{"User-Agent": "BadBot/1.0"}); rec.Code != http.StatusForbidden {
		t.Fatalf("trap: code %d, want 403", rec.Code)
	}

	f.clock.advance(5 * time.Second)
	appendFile(t, f.path, `{"id":"ops:pardon","kind":"ip","match":"192.0.2.1","action":"pardon","added":"`+
		f.clock.now().Format(time.RFC3339Nano)+`"}`+"\n")
	f.clock.advance(10 * time.Second)

	// The first request after the pardon hits a trap rule: the old ban is
	// lifted and a new one is set.
	if rec := f.serve("192.0.2.1:1", "/", map[string]string{"User-Agent": "ShortBot/1.0"}); rec.Code != http.StatusForbidden {
		t.Fatalf("trap after pardon: code %d, want 403", rec.Code)
	}

	ban, ok := f.b.traps.lookup(ip, f.clock.now())
	if !ok || ban.rule.ID != "short-bot" {
		t.Fatalf("ban after pardon = %+v, %v; want the short-bot ban", ban, ok)
	}

	if rec := f.serve("192.0.2.1:1", "/", nil); rec.Code != http.StatusForbidden {
		t.Errorf("clean request after new trap: code %d, want 403", rec.Code)
	}

	pardons := logEvents(t, f.logs.String(), "bantasy.pardon")
	if len(pardons) != 1 || pardons[0]["client.address"] != "192.0.2.1" ||
		pardons[0]["bantasy.rule.id"] != "ops:pardon" || pardons[0]["bantasy.cause"] != "bad-bot" {
		t.Errorf("pardon lines = %v", pardons)
	}

	f.clock.advance(60 * time.Second)

	if rec := f.serve("192.0.2.1:1", "/", nil); rec.Code != http.StatusOK {
		t.Errorf("after the new ban expires: code %d, want 200", rec.Code)
	}
}

func TestServeIPBanIPRuleSetsNoTrap(t *testing.T) {
	f := newFixture(t, `{"id":"ip","kind":"ip","match":"192.0.2.1","action":"ban-ip"}`+"\n", nil)

	if rec := f.serve("192.0.2.1:1", "/", nil); rec.Code != http.StatusForbidden {
		t.Errorf("code %d, want 403", rec.Code)
	}

	if traps := logEvents(t, f.logs.String(), "bantasy.trap"); len(traps) != 0 {
		t.Errorf("an ip rule set a trap ban: %v", traps)
	}
}

func TestServeTrapBanDefaultSeconds(t *testing.T) {
	f := newFixture(t, `{"id":"trap","kind":"path","match":"^/trap","action":"ban-ip"}`+"\n",
		func(c *Config) { c.TrapBanSeconds = 120 })

	f.serve("192.0.2.1:1", "/trap", nil)

	traps := logEvents(t, f.logs.String(), "bantasy.trap")
	if len(traps) != 1 || traps[0]["bantasy.ban.seconds"] != float64(120) {
		t.Errorf("trap lines = %v, want one with bantasy.ban.seconds 120", traps)
	}
}

func TestServeMatchesDecodedPath(t *testing.T) {
	f := newFixture(t, `{"kind":"path","match":"\\.php($|\\?)"}`+"\n", nil)

	for _, uri := range []string{"/index%2Ephp", "/index.php?a=1", "/index%2ephp?a=1"} {
		if rec := f.serve("192.0.2.1:1", uri, nil); rec.Code != http.StatusForbidden {
			t.Errorf("%s: code %d, want 403", uri, rec.Code)
		}
	}

	// The log shows the path as sent, not the decoded path the rule saw.
	if blocks := logEvents(t, f.logs.String(), "bantasy.block"); blocks[0]["url.path"] != "/index%2Ephp" {
		t.Errorf("url.path = %v, want /index%%2Ephp", blocks[0]["url.path"])
	}
}

func TestRedactQuery(t *testing.T) {
	tests := []struct{ in, want string }{
		{"", ""},
		{"sig=abc&x=1", "sig=REDACTED&x=1"},
		{"x=1&Signature=a&Signature=b", "x=1&Signature=REDACTED&Signature=REDACTED"},
		{"Sig=abc", "Sig=abc"},
		{"sig&x=1", "sig&x=1"},
		{"sig=", "sig=REDACTED"},
		{"si%67=abc&x=1", "si%67=REDACTED&x=1"},
		{"%zz=abc", "%zz=abc"},
	}

	for _, tt := range tests {
		if got := redactQuery(tt.in); got != tt.want {
			t.Errorf("redactQuery(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestServeClientIPHeader(t *testing.T) {
	f := newFixture(t, `{"kind":"ip","match":"203.0.113.7"}`+"\n",
		func(c *Config) { c.ClientIPHeader = "X-Real-Ip" })

	tests := []struct {
		name, remote, header string
		want                 int
	}{
		{"header used", "10.0.0.1:1", "203.0.113.7", http.StatusForbidden},
		{"first token of a list", "10.0.0.1:1", "203.0.113.7, 10.0.0.2", http.StatusForbidden},
		{"header beats RemoteAddr", "203.0.113.7:1", "192.0.2.1", http.StatusOK},
		{"missing header falls back", "203.0.113.7:1", "", http.StatusForbidden},
		{"bad header falls back", "203.0.113.7:1", "not-an-ip", http.StatusForbidden},
		{"mapped IPv6 is unmapped", "10.0.0.1:1", "::ffff:203.0.113.7", http.StatusForbidden},
		{"IPv6 RemoteAddr", "[2001:db8::1]:443", "", http.StatusOK},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := map[string]string{}
			if tt.header != "" {
				h["X-Real-Ip"] = tt.header
			}

			if rec := f.serve(tt.remote, "/", h); rec.Code != tt.want {
				t.Errorf("code %d, want %d", rec.Code, tt.want)
			}
		})
	}
}

func TestNewSharesRuleSet(t *testing.T) {
	captureLog(t)

	a, b := tempPath(t, "a.jsonl"), tempPath(t, "b.jsonl")
	writeFile(t, a, `{"kind":"path","match":"^/trap","action":"ban-ip"}`+"\n")

	next := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusOK) })

	newHandler := func(name string, files []string, trapBanMax, rangeBanThreshold int) http.Handler {
		cfg := CreateConfig()
		cfg.Files = files
		cfg.TrapBanMax = trapBanMax
		cfg.RangeBanThreshold = rangeBanThreshold

		h, err := New(context.Background(), next, cfg, name)
		if err != nil {
			t.Fatal(err)
		}

		return h
	}

	serve := func(h http.Handler, uri string) int {
		req := httptest.NewRequest(http.MethodGet, uri, nil)
		req.RemoteAddr = "192.0.2.9:1"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		return rec.Code
	}

	h1 := newHandler("one", []string{a, b}, 10, 0)
	sameFilesOtherOrder := newHandler("two", []string{b, a}, 10, 0)
	otherMax := newHandler("three", []string{a, b}, 20, 0)
	otherThreshold := newHandler("four", []string{a, b}, 10, 3)

	// A trap on one middleware bans the IP on another with the same config.
	serve(h1, "/trap")

	if code := serve(sameFilesOtherOrder, "/"); code != http.StatusForbidden {
		t.Errorf("same files, other order: code %d, want 403", code)
	}

	if code := serve(otherMax, "/"); code != http.StatusOK {
		t.Errorf("other trapBanMax shares the trap-ban table: code %d, want 200", code)
	}

	if code := serve(otherThreshold, "/"); code != http.StatusOK {
		t.Errorf("other rangeBanThreshold shares the trap-ban table: code %d, want 200", code)
	}
}

func TestNewDefaults(t *testing.T) {
	logs := captureLog(t)

	cfg := CreateConfig()
	if cfg.TrapBanSeconds != 28800 {
		t.Errorf("trapBanSeconds = %d, want 28800", cfg.TrapBanSeconds)
	}

	loaded := func(files []string) string {
		c := CreateConfig()
		c.Files = files
		// A reloadSeconds no other test uses gives a new shared state, so
		// the info lines are logged.
		c.ReloadSeconds = 7

		b, err := newBantasy(http.NotFoundHandler(), c, "x", time.Now)
		if err != nil {
			t.Fatal(err)
		}

		paths := make([]string, 0, len(b.rules.files))
		for _, f := range b.rules.files {
			paths = append(paths, f.path)
		}

		return strings.Join(paths, " ")
	}

	if got, want := loaded(nil), "/etc/bantasy/static/static.jsonl /etc/bantasy/dynamic/dynamic.jsonl"; got != want {
		t.Errorf("no files: loads %q, want %q", got, want)
	}

	if got := loaded([]string{"/x/rules.jsonl"}); got != "/x/rules.jsonl" {
		t.Errorf("a files list: loads %q, want only that list", got)
	}

	for _, want := range []string{
		`{"body":"reading rule file (default)","file.path":"/etc/bantasy/static/static.jsonl","otel.scope.name":"bantasy","severity_text":"INFO"}`,
		`{"body":"reading rule file","file.path":"/x/rules.jsonl","otel.scope.name":"bantasy","severity_text":"INFO"}`,
	} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("no log line with %s in:\n%s", want, logs)
		}
	}
}

func TestNewValidatesConfig(t *testing.T) {
	tests := []struct {
		name string
		edit func(*Config)
	}{
		{"bad status", func(c *Config) { c.StatusCode = 99 }},
		{"negative reload", func(c *Config) { c.ReloadSeconds = -1 }},
		{"zero trapBanSeconds", func(c *Config) { c.TrapBanSeconds = 0 }},
		{"zero trapBanMax", func(c *Config) { c.TrapBanMax = 0 }},
		{"negative rangeBanThreshold", func(c *Config) { c.RangeBanThreshold = -1 }},
		{"rangeBanThreshold over trapBanMax", func(c *Config) { c.RangeBanThreshold = c.TrapBanMax + 1 }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := CreateConfig()
			cfg.Files = []string{"/nonexistent/rules.jsonl"}
			tt.edit(cfg)

			if _, err := New(context.Background(), http.NotFoundHandler(), cfg, "x"); err == nil {
				t.Error("want an error")
			}
		})
	}
}

const rangeRules = `{"id":"trap","kind":"path","match":"^/trap","action":"ban-ip","banSeconds":60}
{"id":"office","kind":"ip","match":"192.0.2.99","action":"allow"}
`

func TestServeRangeTrapBan(t *testing.T) {
	f := newFixture(t, rangeRules, func(c *Config) { c.RangeBanThreshold = 2 })

	f.serve("192.0.2.1:1", "/trap", nil)
	f.serve("192.0.2.2:1", "/trap?x=1", nil)

	rt := logEvents(t, f.logs.String(), "bantasy.range_trap")
	if len(rt) != 1 {
		t.Fatalf("want 1 range-trap line, got %d: %s", len(rt), f.logs)
	}

	want := map[string]any{
		"event.name": "bantasy.range_trap", "otel.scope.name": "bantasy", "bantasy.middleware": "test",
		"client.address": "192.0.2.2", "url.path": "/trap", "url.query": "x=1",
		"bantasy.ban.range": "192.0.2.0/24", "bantasy.ban.ips": float64(2), "bantasy.rule.id": "trap",
		"bantasy.ban.seconds": float64(60), "bantasy.ban.expires": "2026-11-15T03:01:00Z",
	}
	if !reflect.DeepEqual(rt[0], want) {
		t.Errorf("range-trap line:\n got %v\nwant %v", rt[0], want)
	}

	if rec := f.serve("192.0.2.3:1", "/", nil); rec.Code != http.StatusForbidden {
		t.Errorf("other IP in the range: code %d, want 403", rec.Code)
	}

	blocks := logEvents(t, f.logs.String(), "bantasy.block")
	last := blocks[len(blocks)-1]

	if last["bantasy.action"] != "trap-ban" || last["bantasy.ban.range"] != "192.0.2.0/24" || last["bantasy.cause"] != "trap" {
		t.Errorf("block line = %v, want trap-ban with range 192.0.2.0/24", last)
	}

	// A trap hit from an IP in the range still sets a trap ban on that IP,
	// so it counts toward wider prefixes.
	if rec := f.serve("192.0.2.3:1", "/trap", nil); rec.Code != http.StatusForbidden {
		t.Errorf("trap hit in the range: code %d, want 403", rec.Code)
	}

	traps := logEvents(t, f.logs.String(), "bantasy.trap")
	if last := traps[len(traps)-1]; last["client.address"] != "192.0.2.3" {
		t.Errorf("last trap line = %v, want client.address 192.0.2.3", last)
	}

	// An allow rule passes a real user behind shared egress in the range.
	if rec := f.serve("192.0.2.99:1", "/", nil); rec.Code != http.StatusOK {
		t.Errorf("allowed IP in the range: code %d, want 200", rec.Code)
	}
}

func TestServeRangeTrapBanPardon(t *testing.T) {
	f := newFixture(t, rangeRules, func(c *Config) { c.RangeBanThreshold = 2 })

	f.serve("192.0.2.1:1", "/trap", nil)
	f.serve("192.0.2.2:1", "/trap", nil)

	f.clock.advance(time.Second)
	appendFile(t, f.path, `{"id":"ops:pardon","kind":"ip","match":"192.0.2.3","action":"pardon","added":"`+
		f.clock.now().Format(time.RFC3339Nano)+`"}`+"\n")
	f.clock.advance(10 * time.Second)

	if rec := f.serve("192.0.2.3:1", "/", nil); rec.Code != http.StatusOK {
		t.Fatalf("pardoned IP in the range: code %d, want 200", rec.Code)
	}

	pardons := logEvents(t, f.logs.String(), "bantasy.pardon")
	if len(pardons) != 1 || pardons[0]["bantasy.ban.range"] != "192.0.2.0/24" ||
		pardons[0]["bantasy.rule.id"] != "ops:pardon" || pardons[0]["bantasy.cause"] != "trap" {
		t.Errorf("pardon lines = %v", pardons)
	}

	if rec := f.serve("192.0.2.4:1", "/", nil); rec.Code != http.StatusOK {
		t.Errorf("other IP in the lifted range: code %d, want 200", rec.Code)
	}

	if rec := f.serve("192.0.2.1:1", "/", nil); rec.Code != http.StatusForbidden {
		t.Errorf("trap-banned IP in the lifted range: code %d, want 403", rec.Code)
	}
}
