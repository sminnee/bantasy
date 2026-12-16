package bantasy

import (
	"net/netip"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestTrapTableExpiry(t *testing.T) {
	tt := newTrapTable(10, 0)
	ip := netip.MustParseAddr("192.0.2.1")
	trap := &rule{ID: "trap"}

	tt.add(ip, trapBan{expires: t0.Add(time.Minute), rule: trap}, t0)

	ban, ok := tt.lookup(ip, t0.Add(59*time.Second))
	if !ok || ban.rule != trap {
		t.Fatalf("lookup before expiry = %v, %v", ban, ok)
	}

	if _, ok := tt.lookup(ip, t0.Add(time.Minute)); ok {
		t.Error("ban still live at its expiry")
	}

	if _, ok := tt.lookup(netip.MustParseAddr("192.0.2.2"), t0); ok {
		t.Error("other IP is banned")
	}
}

func TestTrapTableExtendsOnly(t *testing.T) {
	tt := newTrapTable(10, 0)
	ip := netip.MustParseAddr("2001:db8::1")

	tt.add(ip, trapBan{expires: t0.Add(time.Hour)}, t0)
	tt.add(ip, trapBan{expires: t0.Add(time.Minute)}, t0)

	if _, ok := tt.lookup(ip, t0.Add(30*time.Minute)); !ok {
		t.Error("a shorter ban shortened the existing ban")
	}
}

func TestTrapTableBound(t *testing.T) {
	addr := netip.MustParseAddr

	tt := newTrapTable(3, 0)
	tt.add(addr("192.0.2.1"), trapBan{expires: t0.Add(1 * time.Minute)}, t0)
	tt.add(addr("192.0.2.2"), trapBan{expires: t0.Add(3 * time.Minute)}, t0)
	tt.add(addr("192.0.2.3"), trapBan{expires: t0.Add(2 * time.Minute)}, t0)

	// Full, nothing expired: one entry goes, and the new one is in.
	tt.add(addr("192.0.2.4"), trapBan{expires: t0.Add(10 * time.Minute)}, t0)

	if len(tt.bans) != 3 {
		t.Fatalf("table has %d entries, want 3", len(tt.bans))
	}

	if _, ok := tt.lookup(addr("192.0.2.4"), t0); !ok {
		t.Error("new entry is missing")
	}

	// Full, all old entries expired: the sweep drops them all, so no live
	// entry goes.
	now := t0.Add(5 * time.Minute)
	tt.add(addr("192.0.2.5"), trapBan{expires: now.Add(time.Minute)}, now)

	if len(tt.bans) != 2 {
		t.Errorf("table has %d entries, want 2 after expired entries dropped", len(tt.bans))
	}

	for _, a := range []string{"192.0.2.4", "192.0.2.5"} {
		if _, ok := tt.lookup(addr(a), now); !ok {
			t.Errorf("%s was dropped", a)
		}
	}

	// A range trap ban counts toward the max.
	rt := newTrapTable(3, 2)
	rt.add(addr("192.0.2.1"), trapBan{expires: t0.Add(time.Hour)}, t0)

	if got := rt.add(addr("192.0.2.2"), trapBan{expires: t0.Add(time.Hour)}, t0); len(got) != 1 {
		t.Fatalf("range trap bans added = %d, want 1", len(got))
	}

	rt.add(addr("198.51.100.1"), trapBan{expires: t0.Add(time.Hour)}, t0)

	if n := len(rt.bans) + len(rt.ranges); n != 3 {
		t.Errorf("table with a range trap ban has %d entries, want 3", n)
	}
}

var (
	hour     = time.Hour
	trapRule = &rule{ID: "trap"}
)

// addAll trap-bans each IP for an hour from t0, and returns the prefixes of
// the range trap bans added, sorted.
func addAll(tt *trapTable, ips []string) []string {
	var out []string

	for _, ip := range ips {
		for _, r := range tt.add(netip.MustParseAddr(ip), trapBan{expires: t0.Add(hour), set: t0, rule: trapRule}, t0) {
			out = append(out, r.prefix.String())
		}
	}

	sort.Strings(out)

	return out
}

func TestTrapTableRangeBan(t *testing.T) {
	tt := newTrapTable(100, 4)

	if got := addAll(tt, []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}); len(got) != 0 {
		t.Fatalf("3 IPs added range trap bans %v", got)
	}

	got := tt.add(netip.MustParseAddr("192.0.2.200"), trapBan{expires: t0.Add(hour), set: t0, rule: trapRule}, t0)
	if len(got) != 1 || got[0].prefix.String() != "192.0.2.0/24" || got[0].ips != 4 || got[0].rule != trapRule {
		t.Fatalf("4th IP added %+v, want one range trap ban on 192.0.2.0/24 with 4 IPs", got)
	}

	ban, ok := tt.lookup(netip.MustParseAddr("192.0.2.77"), t0)
	if !ok || ban.prefix.String() != "192.0.2.0/24" {
		t.Errorf("lookup of another IP in the /24 = %+v, %v", ban, ok)
	}

	if _, ok := tt.lookup(netip.MustParseAddr("192.0.3.1"), t0); ok {
		t.Error("an IP outside the /24 is banned")
	}

	if got := addAll(tt, []string{"192.0.2.5"}); len(got) != 0 {
		t.Errorf("a 5th IP added a second range trap ban %v", got)
	}

	// A removed IP that is trap-banned again counts once.
	tt = newTrapTable(100, 2)
	ip := netip.MustParseAddr("198.51.100.1")
	ban = trapBan{expires: t0.Add(hour), set: t0, rule: trapRule}
	tt.add(ip, ban, t0)
	tt.removeIf(ip, ban)

	if got := tt.add(ip, ban, t0); len(got) != 0 {
		t.Errorf("IP trap-banned again after removal added %+v", got)
	}
}

// swarm is shaped like the swarm of 16 Dec 2026 in 104.28.192.0/18: 22
// IPs, 4 each in three /24s, and the rest spread over nearby /24s.
var swarm = []string{
	"104.28.219.3", "104.28.219.17", "104.28.219.88", "104.28.219.200",
	"104.28.251.9", "104.28.251.40", "104.28.251.41", "104.28.251.130",
	"104.28.252.1", "104.28.252.66", "104.28.252.67", "104.28.252.250",
	"104.28.217.5", "104.28.217.6", "104.28.218.12",
	"104.28.249.7", "104.28.249.8", "104.28.254.90", "104.28.254.91",
	"104.28.200.1", "104.28.200.2", "104.28.230.4",
}

func TestTrapTableRangeBanLevels(t *testing.T) {
	// With N=3, the default: no /18, as 22 IPs are fewer than 24.
	want := "104.28.216.0/22 104.28.219.0/24 104.28.240.0/20 104.28.248.0/22 " +
		"104.28.251.0/24 104.28.252.0/22 104.28.252.0/24"

	sorted := append([]string(nil), swarm...)
	sort.Slice(sorted, func(i, j int) bool {
		return netip.MustParseAddr(sorted[i]).Less(netip.MustParseAddr(sorted[j]))
	})

	reversed := make([]string, 0, len(sorted))
	for i := len(sorted) - 1; i >= 0; i-- {
		reversed = append(reversed, sorted[i])
	}

	for name, ips := range map[string][]string{"address order": sorted, "reverse order": reversed} {
		if got := strings.Join(addAll(newTrapTable(100, 3), ips), " "); got != want {
			t.Errorf("%s: range trap bans %q, want %q", name, got, want)
		}
	}

	// 2 IPs in each of the four /24s of one /22: only the /22 reaches its
	// threshold.
	wide := []string{
		"198.51.100.1", "198.51.100.2", "198.51.101.1", "198.51.101.2",
		"198.51.102.1", "198.51.102.2", "198.51.103.1", "198.51.103.2",
	}
	if got := strings.Join(addAll(newTrapTable(100, 4), wide), " "); got != "198.51.100.0/22" {
		t.Errorf("spread over a /22: range trap bans %q, want 198.51.100.0/22", got)
	}
}

func TestTrapTableRangeBanExpired(t *testing.T) {
	tt := newTrapTable(100, 2)
	tt.add(netip.MustParseAddr("192.0.2.1"), trapBan{expires: t0.Add(time.Minute), set: t0, rule: trapRule}, t0)

	// The first ban has expired, so the second IP does not count to 2.
	later := t0.Add(time.Minute)
	if got := tt.add(netip.MustParseAddr("192.0.2.2"), trapBan{expires: later.Add(time.Minute), set: later, rule: trapRule}, later); len(got) != 0 {
		t.Fatalf("an expired trap ban counted: %+v", got)
	}

	got := tt.add(netip.MustParseAddr("192.0.2.3"), trapBan{expires: later.Add(time.Minute), set: later, rule: trapRule}, later)
	if len(got) != 1 {
		t.Fatalf("range trap bans added = %+v, want 1", got)
	}

	if _, ok := tt.lookup(netip.MustParseAddr("192.0.2.9"), later.Add(59*time.Second)); !ok {
		t.Error("range trap ban not live before its expiry")
	}

	if _, ok := tt.lookup(netip.MustParseAddr("192.0.2.9"), later.Add(time.Minute)); ok {
		t.Error("range trap ban still live at its expiry")
	}
}

func TestTrapTableRangeBanOff(t *testing.T) {
	if got := addAll(newTrapTable(100, 0), swarm); len(got) != 0 {
		t.Errorf("threshold 0 added range trap bans %v", got)
	}

	v6 := []string{"2001:db8::1", "2001:db8::2", "2001:db8::3"}
	if got := addAll(newTrapTable(100, 1), v6); len(got) != 0 {
		t.Errorf("IPv6 added range trap bans %v", got)
	}
}
