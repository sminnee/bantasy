// Package bantasy is a Traefik middleware plugin that blocks requests by
// rules read from JSONL rule files. See docs/adr/0001-rule-model.md.
package bantasy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"
)

// The static and dynamic rule files. See CONTEXT.md and ADR 0002.
const (
	defaultStaticFile  = "/etc/bantasy/static/static.jsonl"
	defaultDynamicFile = "/etc/bantasy/dynamic/dynamic.jsonl"
)

// Config is the plugin configuration.
type Config struct {
	Files          []string `json:"files,omitempty"`
	ReloadSeconds  int      `json:"reloadSeconds,omitempty"`
	StatusCode     int      `json:"statusCode,omitempty"`
	Body           string   `json:"body,omitempty"`
	ClientIPHeader string   `json:"clientIpHeader,omitempty"`
	LogBlocks      bool     `json:"logBlocks,omitempty"`
	TrapBanSeconds int      `json:"trapBanSeconds,omitempty"`
	TrapBanMax     int      `json:"trapBanMax,omitempty"`
	// RangeBanThreshold is N for range trap bans (see CONTEXT.md). 0 sets
	// none.
	RangeBanThreshold int `json:"rangeBanThreshold,omitempty"`
	// TrapBanCapSeconds is the longest time that doubling gives a repeat
	// trap ban.
	TrapBanCapSeconds int `json:"trapBanCapSeconds,omitempty"`
	// StrikeMemorySeconds is how long after a trap ban ends the next one on
	// the IP still doubles. 0 turns doubling off.
	StrikeMemorySeconds int `json:"strikeMemorySeconds,omitempty"`
}

// CreateConfig returns the default plugin configuration.
func CreateConfig() *Config {
	return &Config{
		ReloadSeconds:     10,
		StatusCode:        http.StatusForbidden,
		LogBlocks:         true,
		TrapBanSeconds:    28800,
		TrapBanMax:        10000,
		RangeBanThreshold: 3,
		// 32 days.
		TrapBanCapSeconds: 2764800,
		// 30 days.
		StrikeMemorySeconds: 2592000,
	}
}

// logger writes one JSON object per line to stdout, where Traefik collects
// plugin output.
var logger = log.New(os.Stdout, "", 0)

// Bantasy is the middleware.
type Bantasy struct {
	next    http.Handler
	name    string
	config  Config
	rules   *ruleSet
	traps   *trapTable
	now     func() time.Time
	trapBan time.Duration
}

// New makes a bantasy middleware.
func New(_ context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
	b, err := newBantasy(next, config, name, time.Now)
	if err != nil {
		// Explicit nil: under Yaegi, `return newBantasy(...)` loses err.
		return nil, err
	}

	return b, nil
}

func newBantasy(next http.Handler, config *Config, name string, now func() time.Time) (*Bantasy, error) {
	if err := validate(config); err != nil {
		return nil, fmt.Errorf("bantasy %s: %w", name, err)
	}

	cfg := *config

	defaulted := len(cfg.Files) == 0
	if defaulted {
		// The default is set here, not in CreateConfig, so that no list
		// merge in Traefik can join it to the user's files.
		cfg.Files = []string{defaultStaticFile, defaultDynamicFile}
	}

	s := sharedState(cfg.Files, defaulted, time.Duration(cfg.ReloadSeconds)*time.Second, trapConfig{
		max:       cfg.TrapBanMax,
		threshold: cfg.RangeBanThreshold,
		maxLength: time.Duration(cfg.TrapBanCapSeconds) * time.Second,
		memory:    time.Duration(cfg.StrikeMemorySeconds) * time.Second,
	}, now)

	b := &Bantasy{
		next:    next,
		name:    name,
		config:  cfg,
		trapBan: time.Duration(cfg.TrapBanSeconds) * time.Second,
		rules:   s.rules,
		traps:   s.traps,
		now:     now,
	}

	return b, nil
}

func validate(c *Config) error {
	switch {
	case c.ReloadSeconds < 0:
		return errors.New("reloadSeconds is negative")
	case c.StatusCode < 100 || c.StatusCode > 599:
		return fmt.Errorf("statusCode %d is not an HTTP status", c.StatusCode)
	case c.TrapBanSeconds <= 0 || c.TrapBanSeconds > maxBanSeconds:
		return fmt.Errorf("trapBanSeconds must be 1 to %d", maxBanSeconds)
	case c.TrapBanMax <= 0:
		return errors.New("trapBanMax must be positive")
	case c.RangeBanThreshold < 0 || c.RangeBanThreshold > c.TrapBanMax:
		return errors.New("rangeBanThreshold must be 0 to trapBanMax")
	}

	return validateStrikes(c)
}

// validateStrikes checks the repeat trap ban keys.
func validateStrikes(c *Config) error {
	switch {
	case c.TrapBanCapSeconds <= 0 || c.TrapBanCapSeconds > maxBanSeconds:
		return fmt.Errorf("trapBanCapSeconds must be 1 to %d", maxBanSeconds)
	case c.StrikeMemorySeconds < 0 || c.StrikeMemorySeconds > maxBanSeconds:
		return fmt.Errorf("strikeMemorySeconds must be 0 to %d", maxBanSeconds)
	}

	return nil
}

func (b *Bantasy) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	ip := b.clientAddr(req)
	in := newRequest(ip, matchURI(req), req.UserAgent(), req.Referer())
	d := decide(b.rules.current(), b.traps, in, b.now())

	if d.lift != nil {
		b.pardon(ip, d)
	}

	switch d.action {
	case "", actionAllow:
		b.next.ServeHTTP(rw, req)

		return
	case outcomeTrap:
		if ip.IsValid() {
			b.trap(req, ip, d)
		} else {
			b.logBlock(req, ip, d)
		}
	case outcomeTrapExtend:
		b.extend(req, ip, d)
	default:
		b.logBlock(req, ip, d)
	}

	b.block(rw)
}

// trap puts ip in the trap-ban table and logs a trap line, one range-trap
// line for each range trap ban that the trap ban sets off, and one
// range-extend line for each range trap ban that it extends.
func (b *Bantasy) trap(req *http.Request, ip netip.Addr, d decision) {
	r := d.rule

	base := b.trapBan
	if r.BanSeconds > 0 {
		base = time.Duration(r.BanSeconds) * time.Second
	}

	now := b.now()
	ban, added, moved := b.traps.add(ip, r, base, d.fresh, now)

	var ev map[string]any

	if ban.set.Equal(now) {
		ev = b.requestEvent(eventTrap, req, ip)
		ev[fieldRuleReason] = r.Reason
	} else {
		// A concurrent request set the ban first, and add only extended it.
		ev = b.requestEvent(eventTrapExtend, req, ip)
		ev[fieldCause] = ban.rule.ID
	}

	ev[fieldRuleID] = r.ID
	ev[fieldBanSeconds] = int(ban.length / time.Second)
	ev[fieldBanExpires] = formatTime(ban.expires)
	ev[fieldBanStrikes] = ban.strikes
	logEvent(ev)

	for _, rb := range added {
		ev := b.requestEvent(eventRangeTrap, req, ip)
		ev[fieldBanRange] = rb.prefix.String()
		ev[fieldBanIPs] = rb.ips
		ev[fieldRuleID] = r.ID
		ev[fieldBanSeconds] = int(rb.length / time.Second)
		ev[fieldBanExpires] = formatTime(rb.expires)
		logEvent(ev)
	}

	b.logRangeExtends(req, ip, r, moved)
}

// extend moves the end of ip's own trap ban when a trap rule matches again,
// and logs a trap-extend line and one range-extend line for each range trap
// ban that it extends.
func (b *Bantasy) extend(req *http.Request, ip netip.Addr, d decision) {
	ban, moved := b.traps.extend(ip, d.ban, b.now())

	ev := b.requestEvent(eventTrapExtend, req, ip)
	ev[fieldRuleID] = d.rule.ID
	ev[fieldCause] = ban.rule.ID
	ev[fieldBanStrikes] = ban.strikes
	ev[fieldBanSeconds] = int(ban.length / time.Second)
	ev[fieldBanExpires] = formatTime(ban.expires)
	logEvent(ev)

	b.logRangeExtends(req, ip, d.rule, moved)
}

// logRangeExtends logs one range-extend line for each range trap ban in
// moved. r is the trap rule that the request matched.
func (b *Bantasy) logRangeExtends(req *http.Request, ip netip.Addr, r *rule, moved []trapBan) {
	for _, rb := range moved {
		ev := b.requestEvent(eventRangeExtend, req, ip)
		ev[fieldBanRange] = rb.prefix.String()
		ev[fieldRuleID] = r.ID
		ev[fieldBanSeconds] = int(rb.length / time.Second)
		ev[fieldBanExpires] = formatTime(rb.expires)
		logEvent(ev)
	}
}

// pardon removes ip's lifted trap ban and logs a pardon line. It runs before
// trap: add only extends a live entry, and that entry's old set time would
// let the pardon lift the new ban too.
func (b *Bantasy) pardon(ip netip.Addr, d decision) {
	if !b.traps.removeIf(ip, d.lifted) {
		return
	}

	ev := b.event(eventPardon)
	ev[fieldClientAddress] = ip.String()
	ev[fieldRuleID] = d.lift.ID
	ev[fieldCause] = d.lifted.rule.ID

	if d.lifted.prefix.IsValid() {
		ev[fieldBanRange] = d.lifted.prefix.String()
	}

	logEvent(ev)
}

// logBlock logs a block or trap-block line, when logBlocks is on. A trap
// rule match from an invalid IP sets no trap ban and logs as a block.
func (b *Bantasy) logBlock(req *http.Request, ip netip.Addr, d decision) {
	if !b.config.LogBlocks {
		return
	}

	r := d.rule

	if d.action == outcomeTrapBlock {
		// This request did not match the trap rule; the trap rule is the
		// cause of the ban.
		ev := b.requestEvent(eventTrapBlock, req, ip)
		ev[fieldCause] = r.ID
		ev[fieldRuleReason] = r.Reason
		ev[fieldRuleSource] = r.Source
		ev[fieldBanExpires] = formatTime(d.ban.expires)

		if d.ban.prefix.IsValid() {
			ev[fieldBanRange] = d.ban.prefix.String()
		}

		logEvent(ev)

		return
	}

	ev := b.requestEvent(eventBlock, req, ip)
	ev[fieldRuleKind] = r.Kind
	ev[fieldRuleMatch] = r.Match
	ev[fieldRuleID] = r.ID
	ev[fieldCause] = r.Cause
	ev[fieldRuleReason] = r.Reason
	ev[fieldRuleSource] = r.Source
	logEvent(ev)
}

func (b *Bantasy) block(rw http.ResponseWriter) {
	// A block is per client IP, so no cache may keep it.
	rw.Header().Set("Cache-Control", "no-store")

	if b.config.Body != "" {
		rw.Header().Set("Content-Type", "text/plain; charset=utf-8")
	}

	rw.WriteHeader(b.config.StatusCode)

	if b.config.Body != "" {
		_, _ = rw.Write([]byte(b.config.Body))
	}
}

// matchURI is what path rules match: the decoded path, plus "?" and the raw
// query when there is one. The path is decoded so that an encoded name (such
// as /index%2Ephp) cannot dodge a rule; the backend decodes it too.
func matchURI(req *http.Request) string {
	if req.URL.RawQuery == "" {
		return req.URL.Path
	}

	return req.URL.Path + "?" + req.URL.RawQuery
}

// clientAddr returns the client IP: the first token of the configured
// header, else the host of RemoteAddr. It returns an invalid Addr when
// neither parses.
func (b *Bantasy) clientAddr(req *http.Request) netip.Addr {
	if b.config.ClientIPHeader != "" {
		v := req.Header.Get(b.config.ClientIPHeader)
		if i := strings.IndexByte(v, ','); i >= 0 {
			v = v[:i]
		}

		if a, err := netip.ParseAddr(strings.TrimSpace(v)); err == nil {
			return a.Unmap().WithZone("")
		}
	}

	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		host = req.RemoteAddr
	}

	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}

	return a.Unmap().WithZone("")
}

// Log field names. They follow the OpenTelemetry semantic conventions where
// one exists; fields that only bantasy uses have the "bantasy." prefix.
const (
	fieldEventName     = "event.name"
	fieldScopeName     = "otel.scope.name"
	fieldMiddleware    = "bantasy.middleware"
	fieldClientAddress = "client.address"
	fieldURLPath       = "url.path"
	fieldURLQuery      = "url.query"
	fieldRuleID        = "bantasy.rule.id"
	fieldRuleKind      = "bantasy.rule.kind"
	fieldRuleMatch     = "bantasy.rule.match"
	fieldRuleReason    = "bantasy.rule.reason"
	fieldRuleSource    = "bantasy.rule.source"
	fieldCause         = "bantasy.cause"
	fieldBanSeconds    = "bantasy.ban.seconds"
	fieldBanExpires    = "bantasy.ban.expires"
	fieldBanRange      = "bantasy.ban.range"
	fieldBanIPs        = "bantasy.ban.ips"
	fieldBanStrikes    = "bantasy.ban.strikes"
	fieldSeverity      = "severity_text"
	fieldFilePath      = "file.path"
	fieldBody          = "body"
)

// Event names, the values of fieldEventName.
const (
	eventBlock       = "bantasy.block"
	eventTrap        = "bantasy." + outcomeTrap
	eventTrapBlock   = "bantasy." + outcomeTrapBlock
	eventTrapExtend  = "bantasy." + outcomeTrapExtend
	eventRangeTrap   = "bantasy.range_trap"
	eventRangeExtend = "bantasy.range_extend"
	eventPardon      = "bantasy.pardon"
)

// event returns a log line with its event and middleware fields.
func (b *Bantasy) event(name string) map[string]any {
	return map[string]any{fieldEventName: name, fieldMiddleware: b.name}
}

// requestEvent returns a log line for one request: event, middleware,
// client.address when ip is valid, url.path and url.query.
func (b *Bantasy) requestEvent(name string, req *http.Request, ip netip.Addr) map[string]any {
	ev := b.event(name)
	logURL(ev, req)

	if ip.IsValid() {
		ev[fieldClientAddress] = ip.String()
	}

	return ev
}

func formatTime(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// logURL sets url.path to the escaped path as sent, and url.query to the
// query with no "?" and with sensitive values redacted.
func logURL(ev map[string]any, req *http.Request) {
	ev[fieldURLPath] = req.URL.EscapedPath()
	ev[fieldURLQuery] = redactQuery(req.URL.RawQuery)
}

// redactedParams is the OpenTelemetry list of query parameters whose values
// url.query must not show. Keys match case-sensitive, after percent-decoding.
var redactedParams = map[string]bool{
	"AWSAccessKeyId":   true,
	"Signature":        true,
	"sig":              true,
	"X-Goog-Signature": true,
}

// redactQuery replaces the value of each parameter in redactedParams with
// REDACTED, and keeps the order and the other parts as sent.
func redactQuery(q string) string {
	if q == "" {
		return ""
	}

	parts := strings.Split(q, "&")
	for i, p := range parts {
		// A key with no "=" has no value to redact.
		j := strings.IndexByte(p, '=')
		if j < 0 {
			continue
		}

		// Decode the key so that an encoded key (si%67) cannot dodge the
		// list; write it as sent.
		k := p[:j]
		if d, err := url.QueryUnescape(k); err == nil {
			k = d
		}

		if redactedParams[k] {
			parts[i] = p[:j] + "=REDACTED"
		}
	}

	return strings.Join(parts, "&")
}

func logEvent(ev map[string]any) {
	ev[fieldScopeName] = "bantasy"

	for k, v := range ev {
		if s, ok := v.(string); ok && s == "" {
			delete(ev, k)
		}
	}

	line, err := json.Marshal(ev)
	if err != nil {
		return
	}

	logger.Println(string(line))
}

func logRuleFile(severity, file, msg string) {
	logEvent(map[string]any{fieldSeverity: severity, fieldFilePath: file, fieldBody: msg})
}

func logInfo(file, msg string) { logRuleFile("INFO", file, msg) }

func logWarn(file, msg string) { logRuleFile("WARN", file, msg) }

func logError(file, msg string) { logRuleFile("ERROR", file, msg) }
