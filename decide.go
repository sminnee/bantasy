package bantasy

import "time"

// The outcomes of decide that are not rule actions. Each blocking outcome
// is also the end of its log event name: "bantasy." + outcome.
const (
	// outcomeTrap: a trap rule matched.
	outcomeTrap = "trap"
	// outcomeTrapBlock: a trap ban blocks a request that matched no trap
	// rule.
	outcomeTrapBlock = "trap_block"
	// outcomeTrapExtend: a trap rule matched from an IP with a live trap
	// ban of its own.
	outcomeTrapExtend = "trap_extend"
)

// decision is the outcome for one request. action is "" (pass, no rule
// matched), allow, block, trap, trap_block or trap_extend. rule is the
// deciding rule: the matched trap rule for trap and trap_extend, and for
// trap_block the trap rule that caused the ban.
type decision struct {
	action string
	rule   *rule
	// ban is the trap ban that blocks the request, for trap_block and
	// trap_extend.
	ban trapBan
	// fresh is set, for trap, when a pardon covers the IP's last trap ban,
	// live or expired. The new trap ban is then strike 1.
	fresh bool
	// lift is set when a pardon rule lifts the client's trap ban, lifted.
	// The caller removes the ban; action and rule are then the outcome as
	// if there was no ban.
	lift   *rule
	lifted trapBan
}

// decide applies the evaluation order: allow rules of every kind, then ip
// rules, then the trap-ban table, where a pardon can lift the ban, then
// path, user-agent and referrer rules. A trap rule beats a range trap ban,
// so the IP gets its own trap ban and counts toward wider prefixes. A trap
// rule on an IP with its own live trap ban extends that ban. It has no side
// effects: the caller sets a trap ban on trap, extends one on trap_extend,
// and removes one on lift.
func decide(c *compiled, traps *trapTable, req request, now time.Time) decision {
	r := c.match(req)

	if r != nil && (r.Action == actionAllow || r.Kind == kindIP) {
		return decision{action: r.Action, rule: r}
	}

	trapMatch := r != nil && r.Action == actionBanIP
	d := decision{}

	if ban, ok := traps.lookup(req.ip, now); ok {
		p := c.pardoned(req.ip, ban.set, now)
		if p == nil {
			switch {
			case !trapMatch:
				return decision{action: outcomeTrapBlock, rule: ban.rule, ban: ban}
			case !ban.prefix.IsValid():
				return decision{action: outcomeTrapExtend, rule: r, ban: ban}
			}
		} else {
			d.lift = p
			d.lifted = ban
		}
	}

	if r == nil {
		return d
	}

	d.action = r.Action
	d.rule = r

	if trapMatch {
		d.action = outcomeTrap
		d.fresh = pardonedLast(c, traps, req, now)
	}

	return d
}

// pardonedLast reports whether a pardon covers the client's last trap ban,
// live or expired.
func pardonedLast(c *compiled, traps *trapTable, req request, now time.Time) bool {
	last, ok := traps.last(req.ip)

	return ok && c.pardoned(req.ip, last.set, now) != nil
}
