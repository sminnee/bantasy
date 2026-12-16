package bantasy

import (
	"net/netip"
	"testing"
	"time"
)

func TestDecideOrder(t *testing.T) {
	c := mustCompile(t, `{"id":"ipban","kind":"ip","match":"192.0.2.1"}
{"id":"php","kind":"path","match":"\\.php$"}
{"id":"trap-path","kind":"path","match":"^/trap","action":"ban-ip"}
{"id":"monitor","kind":"user-agent","match":"UptimeRobot","action":"allow"}
{"id":"pardon-one","kind":"ip","match":"192.0.2.3","action":"pardon","added":"2026-11-15T03:00:00Z"}
{"id":"pardon-net","kind":"ip","match":"198.51.100.0/24","action":"pardon","added":"2026-11-15T03:00:00Z"}
{"id":"ipban2","kind":"ip","match":"192.0.2.5"}
{"id":"pardon-ip","kind":"ip","match":"192.0.2.5","action":"pardon","added":"2026-11-15T03:00:00Z"}
{"id":"pardon-future","kind":"ip","match":"192.0.2.6","action":"pardon","added":"2026-11-15T03:05:01Z"}
{"id":"pardon-old","kind":"ip","match":"192.0.2.4","action":"pardon","added":"2026-11-15T03:00:00Z","expires":"2026-11-15T03:00:00Z"}
{"id":"pardon-history","kind":"ip","match":"192.0.2.7","action":"pardon","added":"2026-11-15T03:00:00Z"}
`, t0)

	trapRule := &rule{ID: "trap-rule"}
	traps := newTable(20, 0)

	// Bans set one second before the pardons' added time, except
	// 198.51.100.8, set at it. 192.0.2.7 and 192.0.2.8 have expired bans:
	// strike history.
	before := t0.Add(-time.Second)

	for _, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5", "192.0.2.6", "198.51.100.7"} {
		traps.add(netip.MustParseAddr(ip), trapRule, time.Hour, false, before)
	}

	traps.add(netip.MustParseAddr("198.51.100.8"), trapRule, time.Hour, false, t0)

	for _, ip := range []string{"192.0.2.7", "192.0.2.8"} {
		traps.add(netip.MustParseAddr(ip), trapRule, time.Second, false, before)
	}

	rangeBan := netip.MustParsePrefix("203.0.113.0/24")
	traps.ranges[rangeBan] = trapBan{expires: t0.Add(time.Hour), set: before, rule: trapRule, prefix: rangeBan}

	tests := []struct {
		name, ip, uri, ua string
		want              string // action, rule id, lift id and fresh
	}{
		{"pardon lifts an older ban", "192.0.2.3", "/", "", "  pardon-one"},
		{"lifted ban, then path rule", "192.0.2.3", "/a.php", "", "block php pardon-one"},
		{"CIDR pardon", "198.51.100.7", "/", "", "  pardon-net"},
		{"ban set at added is not lifted", "198.51.100.8", "/", "", "trap_block trap-rule "},
		{"pardon with added past the skew", "192.0.2.6", "/", "", "trap_block trap-rule "},
		{"expired pardon", "192.0.2.4", "/", "", "trap_block trap-rule "},
		{"ip rule beats pardon", "192.0.2.5", "/", "", "block ipban2 "},
		{"allow beats pardon", "192.0.2.3", "/", "UptimeRobot", "allow monitor "},
		{"no match", "192.0.2.9", "/", "", "  "},
		{"path rule", "192.0.2.9", "/a.php", "", "block php "},
		{"trap rule", "192.0.2.9", "/trap", "", "trap trap-path "},
		{"allow beats trap ban", "192.0.2.2", "/", "UptimeRobot", "allow monitor "},
		{"allow beats ip rule", "192.0.2.1", "/", "UptimeRobot", "allow monitor "},
		{"ip rule beats trap ban", "192.0.2.1", "/", "", "block ipban "},
		{"trap ban beats path rule", "192.0.2.2", "/a.php", "", "trap_block trap-rule "},
		{"trap rule extends own trap ban", "192.0.2.2", "/trap", "", "trap_extend trap-path "},
		{"trap ban on clean path", "192.0.2.2", "/", "", "trap_block trap-rule "},
		{"range trap ban beats path rule", "203.0.113.9", "/a.php", "", "trap_block trap-rule "},
		{"trap rule beats range trap ban", "203.0.113.9", "/trap", "", "trap trap-path "},
		{"pardon lifts, then trap rule is fresh", "192.0.2.3", "/trap", "", "trap trap-path pardon-one fresh"},
		{"pardoned history: fresh trap", "192.0.2.7", "/trap", "", "trap trap-path  fresh"},
		{"history: repeat trap", "192.0.2.8", "/trap", "", "trap trap-path "},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := decide(c, traps, newRequest(netip.MustParseAddr(tt.ip), tt.uri, tt.ua, ""), t0)

			id, lift := "", ""
			if d.rule != nil {
				id = d.rule.ID
			}

			if d.lift != nil {
				lift = d.lift.ID
			}

			got := d.action + " " + id + " " + lift
			if d.fresh {
				got += " fresh"
			}

			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}
