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
	// strikes is the number of trap bans on the IP that the doubling
	// counted, this one included. It is 0 for a range trap ban.
	strikes int
	// length is the ban's own time: the doubled time of a trap ban, the
	// base time of a range trap ban. An extension moves expires to at
	// least now plus length.
	length time.Duration
}

// trapSweepInterval is the shortest time between two sweeps of expired
// entries from a full table.
const trapSweepInterval = time.Minute

// dropSample is how many trap bans dropAny looks at for an expired one.
const dropSample = 16

// rangeLevels are the prefix lengths of range trap bans, narrowest first.
// The threshold doubles at each level: N, 2N, 4N, 8N.
var rangeLevels = [4]int{24, 22, 20, 18}

// trapTable holds trap bans in memory: on one IP, and with a threshold, on
// IPv4 prefixes. It holds at most max entries of both sorts together. An
// expired trap ban on one IP stays as strike history until its forget time,
// expires plus memory.
type trapTable struct {
	mu        sync.RWMutex
	max       int
	threshold int
	// maxLength is the longest time that doubling gives a trap ban.
	maxLength time.Duration
	// memory is how long after a trap ban ends the next one still counts
	// as a repeat. 0 turns doubling off.
	memory time.Duration
	bans   map[[16]byte]trapBan
	ranges map[netip.Prefix]trapBan
	// byNet18 holds the IPv4 addresses in bans by their /18 network, when
	// threshold is set. A range trap ban needs the IP count of a prefix,
	// and every level is inside one /18.
	byNet18   map[[4]byte]map[[16]byte]bool
	nextSweep time.Time
}

// newTrapTable makes a table of at most maxEntries entries. A threshold of
// 0 adds no range trap bans. maxLength is the longest doubled time, and memory
// the strike memory.
func newTrapTable(maxEntries, threshold int, maxLength, memory time.Duration) *trapTable {
	return &trapTable{
		max:       maxEntries,
		threshold: threshold,
		maxLength: maxLength,
		memory:    memory,
		bans:      map[[16]byte]trapBan{},
		ranges:    map[netip.Prefix]trapBan{},
		byNet18:   map[[4]byte]map[[16]byte]bool{},
	}
}

// add trap-bans ip for the trap rule r with base time base. When ip's last
// trap ban ended less than memory ago and fresh is not set, the new ban is
// one more strike and lasts twice the last one's length, up to maxLength, and
// never less than base. Else it is strike 1 and lasts base. A live trap ban
// on ip (two requests in a race) is only extended, as extend does.
//
// When the table is full, add makes room as makeRoom does.
//
// add also extends each live range trap ban that holds ip, and returns
// those in moved. With a threshold, it then adds a range trap ban on each
// prefix of ip that has enough live trap bans and no live range trap ban,
// for base, and returns those in added.
func (t *trapTable) add(ip netip.Addr, r *rule, base time.Duration, fresh bool, now time.Time) (trapBan, []trapBan, []trapBan) {
	key := ip.As16()

	t.mu.Lock()
	defer t.mu.Unlock()

	var ban trapBan

	old, ok := t.bans[key]

	if ok && now.Before(old.expires) {
		ban = t.extendIP(key, old, now)
	} else {
		ban = trapBan{set: now, rule: r, strikes: 1, length: base}

		if ok && !fresh && t.memory > 0 && now.Before(old.expires.Add(t.memory)) {
			ban.strikes = old.strikes + 1
			ban.length = t.double(old.length, base)
		}

		ban.expires = now.Add(ban.length)

		if !ok {
			t.makeRoom(now)
		}

		t.bans[key] = ban
		t.index(ip)
	}

	moved := t.extendRanges(ip, now)
	added := t.addRanges(ip, r, base, now)

	return ban, added, moved
}

// double returns twice last, at most maxLength, and at least base.
func (t *trapTable) double(last, base time.Duration) time.Duration {
	d := 2 * last
	if d > t.maxLength {
		d = t.maxLength
	}

	if d < base {
		d = base
	}

	return d
}

// extend moves the end of ip's trap ban to at least now plus its length,
// when the entry is still ban, as lookup returned it: the same set time. The
// strikes stay. It also extends each live range trap ban that holds ip. It
// returns ip's ban as it is now, and the range trap bans it moved. When the
// entry is gone or replaced, it changes nothing and returns ban.
func (t *trapTable) extend(ip netip.Addr, ban trapBan, now time.Time) (trapBan, []trapBan) {
	key := ip.As16()

	t.mu.Lock()
	defer t.mu.Unlock()

	old, ok := t.bans[key]
	if !ok || !old.set.Equal(ban.set) {
		return ban, nil
	}

	return t.extendIP(key, old, now), t.extendRanges(ip, now)
}

// extendIP sets the end of old, the entry of key, to at least now plus its
// length, and returns the entry.
func (t *trapTable) extendIP(key [16]byte, old trapBan, now time.Time) trapBan {
	if end := now.Add(old.length); end.After(old.expires) {
		old.expires = end
		t.bans[key] = old
	}

	return old
}

// extendRanges sets the end of each live range trap ban that holds ip to at
// least now plus its length, and returns those it moved.
func (t *trapTable) extendRanges(ip netip.Addr, now time.Time) []trapBan {
	if len(t.ranges) == 0 || !ip.Is4() {
		return nil
	}

	var moved []trapBan

	for _, bits := range rangeLevels {
		p := netip.PrefixFrom(ip, bits).Masked()

		rb, ok := t.ranges[p]
		if !ok || !now.Before(rb.expires) {
			continue
		}

		if end := now.Add(rb.length); end.After(rb.expires) {
			rb.expires = end
			t.ranges[p] = rb
			moved = append(moved, rb)
		}
	}

	return moved
}

// last returns ip's entry, live or history.
func (t *trapTable) last(ip netip.Addr) (trapBan, bool) {
	if !ip.IsValid() {
		return trapBan{}, false
	}

	t.mu.RLock()
	defer t.mu.RUnlock()

	ban, ok := t.bans[ip.As16()]

	return ban, ok
}

// addRanges adds the range trap bans that ip's new trap ban sets off.
func (t *trapTable) addRanges(ip netip.Addr, r *rule, base time.Duration, now time.Time) []trapBan {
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

		rb := trapBan{expires: now.Add(base), set: now, rule: r, prefix: p, ips: counts[i], length: base}

		if _, ok := t.ranges[p]; !ok {
			t.makeRoom(now)
		}

		t.ranges[p] = rb
		added = append(added, rb)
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

// makeRoom frees one entry when the table is full. It drops the entries past
// their forget time, at most once per trapSweepInterval, and then one entry
// as dropAny does if the table is still full. A sweep scans the whole table
// under the write lock, so an attacker who keeps the table full must not
// cause one per request.
func (t *trapTable) makeRoom(now time.Time) {
	if t.size() >= t.max && !now.Before(t.nextSweep) {
		t.dropExpired(now)
		t.nextSweep = now.Add(trapSweepInterval)
	}

	if t.size() >= t.max {
		t.dropAny(now)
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

// dropExpired drops the entries past their forget time: a trap ban on one
// IP at expires plus memory, a range trap ban at expires.
func (t *trapTable) dropExpired(now time.Time) {
	for k, b := range t.bans {
		if !now.Before(b.expires.Add(t.memory)) {
			t.deleteIP(k)
		}
	}

	for p, b := range t.ranges {
		if !now.Before(b.expires) {
			delete(t.ranges, p)
		}
	}
}

// dropAny drops one entry, a trap ban on one IP when there is one. It
// prefers strike history: of the first dropSample trap bans in map order,
// it drops the first expired one, and else the first one. Map order makes
// the choice arbitrary. The sample keeps the cost per add constant when
// the table is full of live trap bans.
func (t *trapTable) dropAny(now time.Time) {
	var first [16]byte

	n := 0

	for k, b := range t.bans {
		if !now.Before(b.expires) {
			t.deleteIP(k)

			return
		}

		if n == 0 {
			first = k
		}

		n++
		if n == dropSample {
			break
		}
	}

	if n > 0 {
		t.deleteIP(first)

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
