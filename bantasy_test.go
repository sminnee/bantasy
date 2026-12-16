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

// logLines returns each log line as a map. A line that is not JSON fails
// the test.
func logLines(t *testing.T, logs string) []map[string]any {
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

		out = append(out, ev)
	}

	return out
}

// logEvents returns the log lines with the given event field.
func logEvents(t *testing.T, logs, event string) []map[string]any {
	t.Helper()

	var out []map[string]any

	for _, ev := range logLines(t, logs) {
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
		"bantasy.rule.match": `\.php`, "client.address": "192.0.2.1",
		"url.path": "/index.php", "url.query": "sig=REDACTED&x=1", "bantasy.rule.reason": "PHP scanner",
	}
	if !reflect.DeepEqual(blocks[0], want) {
		t.Errorf("block line:\n got %v\nwant %v", blocks[0], want)
	}
}

func TestServeDefaultResponse(t *testing.T) {
	f := newFixture(t, `{"kind":"ip","match":"192.0.2.1"}
{"id":"trap","kind":"path","match":"^/trap","action":"ban-ip"}
`, func(c *Config) { c.LogBlocks = false })

	rec := f.serve("192.0.2.1:1", "/", nil)
	if rec.Code != http.StatusForbidden || rec.Body.Len() != 0 {
		t.Errorf("default block = %d %q, want 403 and no body", rec.Code, rec.Body.String())
	}

	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("default block Cache-Control = %q, want no-store", cc)
	}

	// logBlocks false drops block and trap-block lines only.
	f.serve("192.0.2.2:1", "/trap", nil)
	f.serve("192.0.2.2:1", "/", nil)
	f.serve("192.0.2.2:1", "/trap", nil)

	for event, want := range map[string]int{
		"bantasy.block": 0, "bantasy.trap_block": 0, "bantasy.trap": 1, "bantasy.trap_extend": 1,
	} {
		if got := len(logEvents(t, f.logs.String(), event)); got != want {
			t.Errorf("logBlocks false: %d %s lines, want %d", got, event, want)
		}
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
		"bantasy.ban.expires": "2026-11-15T03:01:00Z", "bantasy.ban.strikes": float64(1),
	}
	if !reflect.DeepEqual(traps[0], wantTrap) {
		t.Errorf("trap line:\n got %v\nwant %v", traps[0], wantTrap)
	}

	// One line per blocked request, named by its event alone.
	got := []string{}

	for _, ev := range logLines(t, f.logs.String()) {
		if ev["event.name"] == nil {
			continue
		}

		if _, ok := ev["bantasy.action"]; ok {
			t.Errorf("line has bantasy.action: %v", ev)
		}

		got = append(got, fmt.Sprintf("%v %v %v", ev["event.name"], ev["bantasy.rule.id"], ev["bantasy.cause"]))
	}

	want := []string{
		"bantasy.trap repo:admin-probe <nil>",
		"bantasy.trap_block <nil> repo:admin-probe",
		"bantasy.block ops:ban <nil>",
		"bantasy.block ops:ban <nil>",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("event lines:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestServeRepeatTrapBanDoubles(t *testing.T) {
	f := newFixture(t, `{"id":"trap","kind":"path","match":"^/trap","action":"ban-ip","banSeconds":86400}`+"\n", nil)

	// A trap when the last ban ends is strike 2, for twice the time.
	f.serve("192.0.2.1:1", "/trap", nil)
	f.clock.advance(24 * time.Hour)
	f.serve("192.0.2.1:1", "/trap", nil)

	traps := logEvents(t, f.logs.String(), "bantasy.trap")
	if len(traps) != 2 {
		t.Fatalf("want 2 trap lines, got %d", len(traps))
	}

	if traps[1]["bantasy.ban.strikes"] != float64(2) || traps[1]["bantasy.ban.seconds"] != float64(2*86400) ||
		traps[1]["bantasy.ban.expires"] != "2026-11-18T03:00:00Z" {
		t.Errorf("repeat trap line = %v, want strikes 2, %d seconds, expires 2026-11-18T03:00:00Z", traps[1], 2*86400)
	}
}

func TestServeTrapFromInvalidIPBlocks(t *testing.T) {
	f := newFixture(t, `{"id":"trap","kind":"path","match":"^/trap","action":"ban-ip"}`+"\n", nil)

	if rec := f.serve("not-an-address", "/trap", nil); rec.Code != http.StatusForbidden {
		t.Errorf("code %d, want 403", rec.Code)
	}

	if n := len(logEvents(t, f.logs.String(), "bantasy.trap")); n != 0 {
		t.Errorf("want no trap line, got %d", n)
	}

	if b := logEvents(t, f.logs.String(), "bantasy.block"); len(b) != 1 || b[0]["bantasy.rule.id"] != "trap" {
		t.Errorf("block lines = %v, want one for rule trap", b)
	}
}

func TestServeTrappedRequestExtendsBan(t *testing.T) {
	f := newFixture(t, `{"id":"trap","kind":"path","match":"^/trap","action":"ban-ip","banSeconds":3600}
{"id":"probe","kind":"path","match":"^/probe","action":"ban-ip","banSeconds":60}
`, nil)

	f.serve("192.0.2.1:1", "/trap", nil)

	// A clean request mid-ban moves nothing.
	f.clock.advance(50 * time.Minute)
	f.serve("192.0.2.1:1", "/?x=1", nil)

	tb := logEvents(t, f.logs.String(), "bantasy.trap_block")
	if len(tb) != 1 || tb[0]["bantasy.ban.expires"] != "2026-11-15T04:00:00Z" || tb[0]["url.path"] != "/" {
		t.Errorf("trap-block lines = %v", tb)
	}

	// A trapped request mid-ban moves the end to now plus the ban's own
	// length, even when the matched rule has a shorter time.
	f.serve("192.0.2.1:1", "/probe?y=2", nil)

	ext := logEvents(t, f.logs.String(), "bantasy.trap_extend")
	want := map[string]any{
		"event.name": "bantasy.trap_extend", "otel.scope.name": "bantasy", "bantasy.middleware": "test",
		"client.address": "192.0.2.1", "url.path": "/probe", "url.query": "y=2",
		"bantasy.rule.id": "probe", "bantasy.cause": "trap", "bantasy.ban.strikes": float64(1),
		"bantasy.ban.seconds": float64(3600), "bantasy.ban.expires": "2026-11-15T04:50:00Z",
	}

	if len(ext) != 1 || !reflect.DeepEqual(ext[0], want) {
		t.Errorf("trap-extend lines:\n got %v\nwant %v", ext, want)
	}

	if n := len(logEvents(t, f.logs.String(), "bantasy.trap")); n != 1 {
		t.Errorf("an extension wrote a trap line: %d trap lines", n)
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

	// The pardon resets the doubling.
	if traps := logEvents(t, f.logs.String(), "bantasy.trap"); traps[1]["bantasy.ban.strikes"] != float64(1) {
		t.Errorf("trap after pardon = %v, want strikes 1", traps[1])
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

	// A pardon written after a ban expired also resets the doubling.
	f.serve("192.0.2.1:1", "/", map[string]string{"User-Agent": "ShortBot/1.0"})
	f.clock.advance(5 * time.Minute)
	appendFile(t, f.path, `{"id":"ops:pardon2","kind":"ip","match":"192.0.2.1","action":"pardon","added":"`+
		f.clock.now().Format(time.RFC3339Nano)+`"}`+"\n")
	f.clock.advance(10 * time.Second)
	f.serve("192.0.2.1:1", "/", map[string]string{"User-Agent": "ShortBot/1.0"})

	traps := logEvents(t, f.logs.String(), "bantasy.trap")

	got := make([]string, 0, len(traps))
	for _, tr := range traps {
		got = append(got, fmt.Sprint(tr["bantasy.ban.strikes"]))
	}

	if strings.Join(got, " ") != "1 1 2 1" {
		t.Errorf("trap strikes %v, want 1 1 2 1", got)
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

	newHandler := func(name string, files []string, trapBanMax, rangeBanThreshold int, edit ...func(*Config)) http.Handler {
		cfg := CreateConfig()
		cfg.Files = files
		cfg.TrapBanMax = trapBanMax
		cfg.RangeBanThreshold = rangeBanThreshold

		for _, e := range edit {
			e(cfg)
		}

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
	otherMemory := newHandler("five", []string{a, b}, 10, 0, func(c *Config) { c.StrikeMemorySeconds = 60 })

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

	if code := serve(otherMemory, "/"); code != http.StatusOK {
		t.Errorf("other strikeMemorySeconds shares the trap-ban table: code %d, want 200", code)
	}
}

func TestNewDefaults(t *testing.T) {
	logs := captureLog(t)

	cfg := CreateConfig()
	if cfg.TrapBanSeconds != 28800 {
		t.Errorf("trapBanSeconds = %d, want 28800", cfg.TrapBanSeconds)
	}

	if cfg.TrapBanCapSeconds != 2764800 || cfg.StrikeMemorySeconds != 2592000 {
		t.Errorf("trapBanCapSeconds, strikeMemorySeconds = %d, %d; want 2764800, 2592000",
			cfg.TrapBanCapSeconds, cfg.StrikeMemorySeconds)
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
		{"zero trapBanCapSeconds", func(c *Config) { c.TrapBanCapSeconds = 0 }},
		{"trapBanCapSeconds over 100 years", func(c *Config) { c.TrapBanCapSeconds = maxBanSeconds + 1 }},
		{"negative strikeMemorySeconds", func(c *Config) { c.StrikeMemorySeconds = -1 }},
		{"strikeMemorySeconds over 100 years", func(c *Config) { c.StrikeMemorySeconds = maxBanSeconds + 1 }},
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

	blocks := logEvents(t, f.logs.String(), "bantasy.trap_block")
	if len(blocks) != 1 || blocks[0]["bantasy.ban.range"] != "192.0.2.0/24" || blocks[0]["bantasy.cause"] != "trap" {
		t.Errorf("trap-block lines = %v, want one with range 192.0.2.0/24", blocks)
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

	// A range trap ban set off by a second-strike IP lasts the base time.
	f.clock.advance(2 * time.Hour)
	f.serve("192.0.2.1:1", "/trap", nil)
	f.serve("192.0.2.2:1", "/trap", nil)

	rt = logEvents(t, f.logs.String(), "bantasy.range_trap")
	traps = logEvents(t, f.logs.String(), "bantasy.trap")

	if last := traps[len(traps)-1]; last["bantasy.ban.strikes"] != float64(2) || last["bantasy.ban.seconds"] != float64(120) {
		t.Errorf("second trap = %v, want strikes 2 and 120 seconds", last)
	}

	if len(rt) != 2 || rt[1]["bantasy.ban.seconds"] != float64(60) {
		t.Errorf("range-trap lines = %v, want a second one with 60 seconds", rt)
	}
}

func TestServeTrapInRangeExtendsRanges(t *testing.T) {
	f := newFixture(t, rangeRules, func(c *Config) { c.RangeBanThreshold = 2 })

	// 2 trap bans in 192.0.2.0/24 and 2 more in other /24s of
	// 192.0.0.0/22 set off a /24 and a /22 range trap ban.
	for _, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.1.1", "192.0.0.1"} {
		f.serve(ip+":1", "/trap", nil)
	}

	if n := len(logEvents(t, f.logs.String(), "bantasy.range_trap")); n != 2 {
		t.Fatalf("want 2 range-trap lines (/24, /22), got %d: %s", n, f.logs)
	}

	extends := func() []string {
		evs := logEvents(t, f.logs.String(), "bantasy.range_extend")

		out := make([]string, 0, len(evs))
		for _, ev := range evs {
			out = append(out, fmt.Sprintf("%v %v", ev["bantasy.ban.range"], ev["bantasy.ban.expires"]))
		}

		return out
	}

	// A regular URL from the prefix moves nothing.
	f.clock.advance(30 * time.Second)
	f.serve("192.0.2.9:1", "/", nil)

	if got := extends(); len(got) != 0 {
		t.Errorf("a clean request moved ranges: %v", got)
	}

	// A trap from a new IP in the /24 moves the /24 and the /22.
	f.serve("192.0.2.9:1", "/trap", nil)

	want := "192.0.2.0/24 2026-11-15T03:01:30Z,192.0.0.0/22 2026-11-15T03:01:30Z"
	if got := strings.Join(extends(), ","); got != want {
		t.Errorf("range-extend lines %v, want %v", got, want)
	}

	// A trap-extend from a banned IP in the /22 only moves the /22.
	f.clock.advance(15 * time.Second)
	f.serve("192.0.1.1:1", "/trap", nil)

	if ext := logEvents(t, f.logs.String(), "bantasy.trap_extend"); len(ext) != 1 {
		t.Fatalf("want 1 trap-extend line, got %d", len(ext))
	}

	want += ",192.0.0.0/22 2026-11-15T03:01:45Z"
	if got := strings.Join(extends(), ","); got != want {
		t.Errorf("range-extend lines %v, want %v", got, want)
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
