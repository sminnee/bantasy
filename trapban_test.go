package bantasy

import (
	"net/netip"
	"sort"
	"strings"
	"testing"
	"time"
)

// The CreateConfig defaults.
const (
	day       = 24 * time.Hour
	defCap    = 32 * day
	defMemory = 30 * day
)

// newTable makes a table with the default cap and strike memory.
func newTable(maxEntries, threshold int) *trapTable {
	return newTrapTable(maxEntries, threshold, defCap, defMemory)
}

// trapIP trap-bans ip with trapRule for base at now, not fresh, and returns
// the range trap bans added.
func trapIP(tt *trapTable, ip string, base time.Duration, now time.Time) []trapBan {
	_, added, _ := tt.add(netip.MustParseAddr(ip), trapRule, base, false, now)

	return added
}

func TestTrapTableExpiry(t *testing.T) {
	tt := newTable(10, 0)
	ip := netip.MustParseAddr("192.0.2.1")
	trap := &rule{ID: "trap"}

	tt.add(ip, trap, time.Minute, false, t0)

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

func TestTrapTableAddToLiveBanExtends(t *testing.T) {
	ip := netip.MustParseAddr("2001:db8::1")

	tt := newTable(10, 0)
	tt.add(ip, trapRule, time.Hour, false, t0)

	// A second add while the ban is live (a race) extends it to now plus
	// its own length. It is not a strike, and the shorter base is not used.
	now := t0.Add(10 * time.Minute)

	ban, _, _ := tt.add(ip, trapRule, time.Minute, false, now)
	if ban.strikes != 1 || !ban.expires.Equal(now.Add(time.Hour)) || !ban.set.Equal(t0) {
		t.Errorf("add to a live ban = %+v, want strikes 1, expires %v, set %v", ban, now.Add(time.Hour), t0)
	}
}

func TestTrapTableBound(t *testing.T) {
	addr := netip.MustParseAddr

	tt := newTable(3, 0)
	trapIP(tt, "192.0.2.1", 1*time.Minute, t0)
	trapIP(tt, "192.0.2.2", 3*time.Minute, t0)
	trapIP(tt, "192.0.2.3", 2*time.Minute, t0)

	// Full, nothing expired: one entry goes, and the new one is in.
	trapIP(tt, "192.0.2.4", 10*time.Minute, t0)

	if len(tt.bans) != 3 {
		t.Fatalf("table has %d entries, want 3", len(tt.bans))
	}

	if _, ok := tt.lookup(addr("192.0.2.4"), t0); !ok {
		t.Error("new entry is missing")
	}

	// Full, two old entries expired: they are history, inside the strike
	// memory. One history entry goes, so no live entry goes.
	now := t0.Add(5 * time.Minute)
	trapIP(tt, "192.0.2.5", time.Minute, now)

	if len(tt.bans) != 3 {
		t.Errorf("table has %d entries, want 3", len(tt.bans))
	}

	for _, a := range []string{"192.0.2.4", "192.0.2.5"} {
		if _, ok := tt.lookup(addr(a), now); !ok {
			t.Errorf("%s was dropped", a)
		}
	}

	// At the sweep, an entry past its forget time goes. That makes room,
	// so history inside the strike memory stays.
	ft := newTrapTable(3, 0, defCap, time.Hour)
	trapIP(ft, "192.0.2.1", time.Minute, t0)
	trapIP(ft, "192.0.2.2", time.Minute, t0.Add(30*time.Minute))
	trapIP(ft, "192.0.2.3", time.Hour, t0.Add(30*time.Minute))

	now = t0.Add(time.Hour + time.Minute)
	trapIP(ft, "192.0.2.4", time.Hour, now)

	if _, ok := ft.last(addr("192.0.2.1")); ok {
		t.Error("entry past its forget time was kept")
	}

	if _, ok := ft.last(addr("192.0.2.2")); !ok {
		t.Error("history inside the strike memory was dropped")
	}

	// A range trap ban counts toward the max.
	rt := newTable(3, 2)
	trapIP(rt, "192.0.2.1", time.Hour, t0)

	if got := trapIP(rt, "192.0.2.2", time.Hour, t0); len(got) != 1 {
		t.Fatalf("range trap bans added = %d, want 1", len(got))
	}

	trapIP(rt, "198.51.100.1", time.Hour, t0)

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
		for _, r := range trapIP(tt, ip, hour, t0) {
			out = append(out, r.prefix.String())
		}
	}

	sort.Strings(out)

	return out
}

func TestTrapTableRangeBan(t *testing.T) {
	tt := newTable(100, 4)

	if got := addAll(tt, []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}); len(got) != 0 {
		t.Fatalf("3 IPs added range trap bans %v", got)
	}

	got := trapIP(tt, "192.0.2.200", hour, t0)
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

	// A trap from a new IP inside the live range trap ban extends it to
	// now plus its own length.
	later := t0.Add(30 * time.Minute)
	if _, _, moved := tt.add(netip.MustParseAddr("192.0.2.6"), trapRule, 2*hour, false, later); len(moved) != 1 ||
		moved[0].prefix.String() != "192.0.2.0/24" || !moved[0].expires.Equal(later.Add(hour)) {
		t.Errorf("trap inside the range moved %+v, want 192.0.2.0/24 to %v", moved, later.Add(hour))
	}

	// A range trap ban lasts the base time, also when the IP's own trap
	// ban is a doubled repeat.
	tt = newTable(100, 2)
	trapIP(tt, "192.0.2.1", hour, t0)

	if b, _, _ := tt.add(netip.MustParseAddr("192.0.2.1"), trapRule, hour, false, t0.Add(hour)); b.strikes != 2 {
		t.Fatalf("repeat trap ban strikes = %d, want 2", b.strikes)
	}

	if got := trapIP(tt, "192.0.2.2", hour, t0.Add(hour)); len(got) != 1 || got[0].length != hour {
		t.Errorf("range trap bans after a repeat = %+v, want one of length %v", got, hour)
	}

	// A removed IP that is trap-banned again counts once.
	tt = newTable(100, 2)
	ip := netip.MustParseAddr("198.51.100.1")
	ban, _, _ = tt.add(ip, trapRule, hour, false, t0)
	tt.removeIf(ip, ban)

	if got := trapIP(tt, "198.51.100.1", hour, t0); len(got) != 0 {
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
		if got := strings.Join(addAll(newTable(100, 3), ips), " "); got != want {
			t.Errorf("%s: range trap bans %q, want %q", name, got, want)
		}
	}

	// 2 IPs in each of the four /24s of one /22: only the /22 reaches its
	// threshold.
	wide := []string{
		"198.51.100.1", "198.51.100.2", "198.51.101.1", "198.51.101.2",
		"198.51.102.1", "198.51.102.2", "198.51.103.1", "198.51.103.2",
	}
	if got := strings.Join(addAll(newTable(100, 4), wide), " "); got != "198.51.100.0/22" {
		t.Errorf("spread over a /22: range trap bans %q, want 198.51.100.0/22", got)
	}
}

func TestTrapTableRangeBanExpired(t *testing.T) {
	tt := newTable(100, 2)
	trapIP(tt, "192.0.2.1", time.Minute, t0)

	// The first ban has expired, so the second IP does not count to 2.
	later := t0.Add(time.Minute)
	if got := trapIP(tt, "192.0.2.2", time.Minute, later); len(got) != 0 {
		t.Fatalf("an expired trap ban counted: %+v", got)
	}

	got := trapIP(tt, "192.0.2.3", time.Minute, later)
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
	if got := addAll(newTable(100, 0), swarm); len(got) != 0 {
		t.Errorf("threshold 0 added range trap bans %v", got)
	}

	v6 := []string{"2001:db8::1", "2001:db8::2", "2001:db8::3"}
	if got := addAll(newTable(100, 1), v6); len(got) != 0 {
		t.Errorf("IPv6 added range trap bans %v", got)
	}
}

func TestTrapTableStrikes(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.1")

	// strike returns the strikes and length of the trap ban that add sets
	// at now.
	strike := func(tt *trapTable, base time.Duration, fresh bool, now time.Time) (int, time.Duration) {
		b, _, _ := tt.add(ip, trapRule, base, fresh, now)
		return b.strikes, b.length
	}

	// Each trap after the last ban ends doubles, up to the cap.
	tt := newTable(10, 0)
	now := t0

	for i, want := range []time.Duration{day, 2 * day, 4 * day, 8 * day, 16 * day, 32 * day, 32 * day} {
		n, d := strike(tt, day, false, now)
		if n != i+1 || d != want {
			t.Errorf("trap %d: strikes %d, length %v; want %d, %v", i+1, n, d, i+1, want)
		}

		now = now.Add(d)
	}

	// A base above the cap: the time is the base.
	tt = newTrapTable(10, 0, day, defMemory)
	strike(tt, 2*day, false, t0)

	if n, d := strike(tt, 2*day, false, t0.Add(2*day)); n != 2 || d != 2*day {
		t.Errorf("base above cap: strikes %d, length %v; want 2, 48h", n, d)
	}

	// Never less than the base of the trap rule.
	tt = newTable(10, 0)
	strike(tt, time.Hour, false, t0)

	if n, d := strike(tt, 8*day, false, t0.Add(time.Hour)); n != 2 || d != 8*day {
		t.Errorf("longer base: strikes %d, length %v; want 2, 192h", n, d)
	}

	// The forget time: the memory after the last ban ends.
	tt = newTable(10, 0)
	strike(tt, day, false, t0)

	if n, d := strike(tt, day, false, t0.Add(day+defMemory-time.Second)); n != 2 || d != 2*day {
		t.Errorf("inside the memory: strikes %d, length %v; want 2, 48h", n, d)
	}

	tt = newTable(10, 0)
	strike(tt, day, false, t0)

	if n, d := strike(tt, day, false, t0.Add(day+defMemory)); n != 1 || d != day {
		t.Errorf("at the forget time: strikes %d, length %v; want 1, 24h", n, d)
	}

	// fresh starts at strike 1.
	tt = newTable(10, 0)
	strike(tt, day, false, t0)

	if n, d := strike(tt, day, true, t0.Add(day)); n != 1 || d != day {
		t.Errorf("fresh: strikes %d, length %v; want 1, 24h", n, d)
	}

	// Memory 0 turns doubling off.
	tt = newTrapTable(10, 0, defCap, 0)
	strike(tt, day, false, t0)

	if n, d := strike(tt, day, false, t0.Add(day)); n != 1 || d != day {
		t.Errorf("memory 0: strikes %d, length %v; want 1, 24h", n, d)
	}
}

func TestTrapTableExtend(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.1")

	tt := newTable(10, 0)
	tt.add(ip, trapRule, day, false, t0)
	strike2, _, _ := tt.add(ip, trapRule, day, false, t0.Add(day))

	// Extends to now plus the ban's own length, and keeps strikes and set.
	now := t0.Add(day + time.Hour)

	got, _ := tt.extend(ip, strike2, now)
	if !got.expires.Equal(now.Add(2*day)) || got.strikes != 2 || !got.set.Equal(strike2.set) {
		t.Errorf("extend = %+v, want expires %v, strikes 2, set %v", got, now.Add(2*day), strike2.set)
	}

	if b, ok := tt.lookup(ip, now.Add(2*day-time.Second)); !ok || b.strikes != 2 {
		t.Errorf("lookup before the new end = %+v, %v", b, ok)
	}

	// Never shortens: an extend at an earlier now leaves the end.
	if got, _ := tt.extend(ip, strike2, t0.Add(day)); !got.expires.Equal(now.Add(2 * day)) {
		t.Errorf("extend shortened the ban to %v", got.expires)
	}

	// Does nothing when the entry has another set time.
	stale := strike2
	stale.set = t0

	if _, moved := tt.extend(ip, stale, now.Add(time.Hour)); moved != nil {
		t.Errorf("stale extend moved ranges %+v", moved)
	}

	if b, _ := tt.last(ip); !b.expires.Equal(now.Add(2 * day)) {
		t.Errorf("stale extend changed the end to %v", b.expires)
	}

	// Range trap bans: each live one that holds the IP goes to now plus its
	// own length. Expired ones and ones that do not hold the IP stay.
	rt := newTable(100, 0)
	b, _, _ := rt.add(ip, trapRule, day, false, t0)

	prefix := netip.MustParsePrefix
	rt.ranges[prefix("192.0.2.0/24")] = trapBan{expires: t0.Add(time.Hour), set: t0, prefix: prefix("192.0.2.0/24"), length: time.Hour}
	rt.ranges[prefix("192.0.0.0/22")] = trapBan{expires: t0.Add(time.Hour), set: t0, prefix: prefix("192.0.0.0/22"), length: 2 * time.Hour}
	rt.ranges[prefix("192.0.0.0/20")] = trapBan{expires: t0.Add(time.Minute), set: t0, prefix: prefix("192.0.0.0/20"), length: time.Hour}
	rt.ranges[prefix("192.0.3.0/24")] = trapBan{expires: t0.Add(time.Hour), set: t0, prefix: prefix("192.0.3.0/24"), length: time.Hour}

	now = t0.Add(30 * time.Minute)
	_, moved := rt.extend(ip, b, now)

	gotMoved := make([]string, 0, len(moved))
	for _, m := range moved {
		gotMoved = append(gotMoved, m.prefix.String()+" "+m.expires.Sub(now).String())
	}

	if want := "192.0.2.0/24 1h0m0s,192.0.0.0/22 2h0m0s"; strings.Join(gotMoved, ",") != want {
		t.Errorf("moved %q, want %q", strings.Join(gotMoved, ","), want)
	}

	if r := rt.ranges[prefix("192.0.3.0/24")]; !r.expires.Equal(t0.Add(time.Hour)) {
		t.Errorf("a range that does not hold the IP moved to %v", r.expires)
	}

	if r := rt.ranges[prefix("192.0.0.0/20")]; !r.expires.Equal(t0.Add(time.Minute)) {
		t.Errorf("an expired range moved to %v", r.expires)
	}
}
