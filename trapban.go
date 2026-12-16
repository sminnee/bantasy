package bantasy

import (
	"net/netip"
	"sync"
	"time"
)

// trapBan is one entry of the trap-ban table.
type trapBan struct {
	expires time.Time
	set     time.Time
	// rule is the trap rule that caused the ban.
	rule *rule
	// prefix is the IPv4 prefix of a range trap ban. It is the zero
	// Prefix for a trap ban on one IP.
	prefix netip.Prefix
	// ips is, for a range trap ban, the number of trap-banned IPs in the
	// prefix that set it off.
	ips int
}

// trapSweepInterval is the shortest time between two sweeps of expired
// entries from a full table.
const trapSweepInterval = time.Minute

// rangeLevels are the prefix lengths of range trap bans, narrowest first.
// The threshold doubles at each level: N, 2N, 4N, 8N.
var rangeLevels = [4]int{24, 22, 20, 18}

// trapTable holds trap bans in memory: on one IP, and with a threshold, on
// IPv4 prefixes. It holds at most max entries of both sorts together.
type trapTable struct {
	mu        sync.RWMutex
	max       int
	threshold int
	bans      map[[16]byte]trapBan
	ranges    map[netip.Prefix]trapBan
	// byNet18 holds the IPv4 addresses in bans by their /18 network, when
	// threshold is set. A range trap ban needs the IP count of a prefix,
	// and every level is inside one /18.
	byNet18   map[[4]byte]map[[16]byte]bool
	nextSweep time.Time
}

// newTrapTable makes a table of at most maxEntries entries. A threshold of
// 0 adds no range trap bans.
func newTrapTable(maxEntries, threshold int) *trapTable {
	return &trapTable{
		max:       maxEntries,
		threshold: threshold,
		bans:      map[[16]byte]trapBan{},
		ranges:    map[netip.Prefix]trapBan{},
		byNet18:   map[[4]byte]map[[16]byte]bool{},
	}
}

// add bans ip until expires. An existing ban for ip is only extended, never
// shortened. When the table is full, add drops expired entries, at most once
// per trapSweepInterval, and then any one entry if it is still full. A sweep
// scans the whole table under the write lock, so an attacker who keeps the
// table full must not cause one per request.
//
// With a threshold, add then adds a range trap ban on each prefix of ip
// that has enough live trap bans and no live range trap ban, with the
// expiry of ban. It returns the range trap bans it added.
func (t *trapTable) add(ip netip.Addr, ban trapBan, now time.Time) []trapBan {
	key := ip.As16()

	t.mu.Lock()
	defer t.mu.Unlock()

	if old, ok := t.bans[key]; ok {
		if ban.expires.After(old.expires) {
			t.bans[key] = ban
		}
	} else {
		t.makeRoom(now)
		t.bans[key] = ban
		t.index(ip)
	}

	return t.addRanges(ip, ban, now)
}

// addRanges adds the range trap bans that ip's new trap ban sets off.
func (t *trapTable) addRanges(ip netip.Addr, ban trapBan, now time.Time) []trapBan {
	if t.threshold <= 0 || !ip.Is4() {
		return nil
	}

	counts := t.counts(ip, now)

	var added []trapBan

	for i, bits := range rangeLevels {
		if counts[i] < t.threshold<<i {
			continue
		}

		p := netip.PrefixFrom(ip, bits).Masked()
		if old, ok := t.ranges[p]; ok && now.Before(old.expires) {
			continue
		}

		r := trapBan{expires: ban.expires, set: ban.set, rule: ban.rule, prefix: p, ips: counts[i]}

		if _, ok := t.ranges[p]; !ok {
			t.makeRoom(now)
		}

		t.ranges[p] = r
		added = append(added, r)
	}

	return added
}

// counts returns the number of live trap bans in each rangeLevels prefix
// of ip.
func (t *trapTable) counts(ip netip.Addr, now time.Time) [4]int {
	var counts [4]int

	var prefixes [4]netip.Prefix
	for i, bits := range rangeLevels {
		prefixes[i] = netip.PrefixFrom(ip, bits).Masked()
	}

	for k := range t.byNet18[net18(ip)] {
		if b, ok := t.bans[k]; !ok || !now.Before(b.expires) {
			continue
		}

		other := netip.AddrFrom16(k).Unmap()
		for i, p := range prefixes {
			if p.Contains(other) {
				counts[i]++
			}
		}
	}

	return counts
}

// makeRoom frees one entry when the table is full.
func (t *trapTable) makeRoom(now time.Time) {
	if t.size() >= t.max && !now.Before(t.nextSweep) {
		t.dropExpired(now)
		t.nextSweep = now.Add(trapSweepInterval)
	}

	if t.size() >= t.max {
		t.dropAny()
	}
}

func (t *trapTable) size() int { return len(t.bans) + len(t.ranges) }

// removeIf removes ban, as lookup returned it, when it is still in the
// table, and reports whether it did. A concurrent request can replace the
// ban after a lookup; the new ban must stay.
func (t *trapTable) removeIf(ip netip.Addr, ban trapBan) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	if ban.prefix.IsValid() {
		old, ok := t.ranges[ban.prefix]
		if !ok || !old.set.Equal(ban.set) {
			return false
		}

		delete(t.ranges, ban.prefix)

		return true
	}

	key := ip.As16()

	old, ok := t.bans[key]
	if !ok || !old.set.Equal(ban.set) {
		return false
	}

	t.deleteIP(key)

	return true
}

// lookup returns the live ban for ip, if any: the trap ban on ip, else the
// narrowest live range trap ban that holds ip.
func (t *trapTable) lookup(ip netip.Addr, now time.Time) (trapBan, bool) {
	if !ip.IsValid() {
		return trapBan{}, false
	}

	t.mu.RLock()
	defer t.mu.RUnlock()

	if ban, ok := t.bans[ip.As16()]; ok && now.Before(ban.expires) {
		return ban, true
	}

	if len(t.ranges) == 0 || !ip.Is4() {
		return trapBan{}, false
	}

	for _, bits := range rangeLevels {
		if ban, ok := t.ranges[netip.PrefixFrom(ip, bits).Masked()]; ok && now.Before(ban.expires) {
			return ban, true
		}
	}

	return trapBan{}, false
}

func (t *trapTable) dropExpired(now time.Time) {
	for k, b := range t.bans {
		if !now.Before(b.expires) {
			t.deleteIP(k)
		}
	}

	for p, b := range t.ranges {
		if !now.Before(b.expires) {
			delete(t.ranges, p)
		}
	}
}

// dropAny drops one entry, a trap ban on one IP when there is one. Map order
// makes the choice arbitrary.
func (t *trapTable) dropAny() {
	for k := range t.bans {
		t.deleteIP(k)

		return
	}

	for p := range t.ranges {
		delete(t.ranges, p)

		return
	}
}

// deleteIP removes the trap ban on key, and its entry in byNet18.
func (t *trapTable) deleteIP(key [16]byte) {
	delete(t.bans, key)

	ip := netip.AddrFrom16(key).Unmap()
	if !ip.Is4() {
		return
	}

	n := net18(ip)
	set := t.byNet18[n]
	delete(set, key)

	if len(set) == 0 {
		delete(t.byNet18, n)
	}
}

// index adds ip to byNet18 when it is IPv4 and threshold is set.
func (t *trapTable) index(ip netip.Addr) {
	if t.threshold <= 0 || !ip.Is4() {
		return
	}

	n := net18(ip)

	set, ok := t.byNet18[n]
	if !ok {
		set = map[[16]byte]bool{}
		t.byNet18[n] = set
	}

	set[ip.As16()] = true
}

func net18(ip netip.Addr) [4]byte {
	return netip.PrefixFrom(ip, 18).Masked().Addr().As4()
}
