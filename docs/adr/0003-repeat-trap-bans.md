# ADR 0003: Repeat trap bans and one log line per block

Status: accepted, 2026-12-16.

## Context

A trap ban on an IP that comes back doubles in time, and a trapped request from a banned IP extends its ban. Before this, a returning bot got the same short ban each time: one IP came back about 14 times in a month. A blocked request also wrote two log lines, and a reader needed `bantasy.action` to know what happened. This ADR extends [ADR 0001](0001-rule-model.md), "Trap bans stay in memory". The terms are in `CONTEXT.md`.

## Decision

### A repeat trap ban doubles

Each strike on an IP lasts twice as long as its last trap ban. It never lasts less than the base time of its trap rule.

| Key | Default | Effect |
|---|---|---|
| `trapBanCapSeconds` | 32 days | The doubling stops here. 32 days is five doublings of a 24-hour base. |
| `strikeMemorySeconds` | 30 days | Counted from the end of the last trap ban. A trap ban after it is strike 1. `0` turns doubling off. |

The memory counts from the end of the ban, not its start. A bot with a 16-day ban is still remembered 30 days after it can come back.

### Strike history stays in memory

The table keeps an expired trap ban as strike history until its forget time. The plugin stays a reader of files only, as ADR 0001 says. So the history is per pod, and a restart clears it. Persistence is a separate decision.

History uses the `trapBanMax` slots. When the table is full, bantasy drops the entries past their forget time, at most once a minute. If the table is still full, it drops one entry, and prefers history to a live trap ban. It does not drop all history at once, because a burst of new IPs would then reset every repeat offender to strike 1.

### A trapped request extends a ban

A trap rule match from an IP with its own live trap ban moves the ban end to at least now plus the ban's own time. It is not a strike. A strike per request would double the ban many times a second.

### Range trap bans keep the base time

A range trap ban blocks real users who share the prefix, so it does not double. A trap or a trap extension from an IP in a live range trap ban moves each live range trap ban that holds the IP. The swarm stays out until the whole prefix stops trapping for one base time.

### A pardon resets the doubling

A pardon says the ban was a mistake, so the next ban must not be longer. A pardon whose `added` is after the IP's last trap ban makes the next trap ban strike 1. This holds also when that ban had already expired.

### One log line per blocked request

`event.name` alone says what happened: `bantasy.trap`, `bantasy.trap_block`, `bantasy.trap_extend` or `bantasy.block`. The `bantasy.action` field goes. A change of ban state adds a line: `bantasy.range_trap`, `bantasy.range_extend` or `bantasy.pardon`. Trap and trap-extend lines carry `bantasy.ban.strikes` and `bantasy.ban.expires`, so a log reader can rebuild the strike history.

## Consequences

- A bot that comes back gets twice its last ban each time, up to `trapBanCapSeconds`.
- A shared IP, such as a NAT, doubles for its real users too. The cap limits this. `bantasy unban` resets it.
- A Traefik restart resets every IP to strike 1. Each pod doubles at its own rate.
- A probing swarm keeps its range trap ban live, and real users behind it stay blocked. An allow rule is the fix, as before.
- Log queries that filter on `bantasy.action` must change to `event.name`.
