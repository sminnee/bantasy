# bantasy glossary

**Rule**: one JSON object on one line of a rule file. It has a kind, a match and an action.
_Avoid_: entry, pattern (use "match" for the pattern field).

**Rule file**: a JSONL file of rules. Any tool can add a rule by appending a line. Several tools share one rule file.
_Avoid_: ban list, config file.

**Rule set**: the live rules that bantasy compiled from one list of rule files. All Middlewares with the same files, `reloadSeconds`, `trapBanMax`, `rangeBanThreshold`, `trapBanCapSeconds` and `strikeMemorySeconds` share one rule set and one trap-ban table.
_Avoid_: ruleset (one word); snapshot, which names the compiled form inside a rule set.

**Kind**: what a rule matches: `ip`, `path`, `user-agent` or `referrer`.
_Avoid_: type.

**Action**: what happens when a rule matches: `block`, `allow`, `ban-ip`, `pardon` or `signal`. The default is `block`. A third-party action has a source prefix, such as `smartypants:block-signup`; bantasy ignores it.

**Ban**: a rule with action `block` and a kind of `ip`, usually with an `expires`.
_Avoid_: blacklist, denylist entry.

**Allow rule**: a rule with action `allow`. A match passes the request, even when a ban, a trap ban or another rule also matches.
_Avoid_: whitelist.

**Trap rule**: a rule with action `ban-ip`. A match blocks the request and gives the client IP a trap ban.
_Avoid_: fail2ban rule, honeypot.

**Trap ban**: an entry in the in-memory trap-ban table. It blocks every request from one client IP, or from one IPv4 prefix for a range trap ban, until it expires or a pardon lifts it. Each Traefik pod has its own table, and a restart clears it.
_Avoid_: temporary ban, jail.

**Strike**: one trap ban on one IP, counted for the doubling. Each strike lasts twice as long as the last, up to `trapBanCapSeconds`. The table keeps an IP's strike history until `strikeMemorySeconds` after its last trap ban ends. A pardon resets it. A range trap ban is not a strike.
_Avoid_: offence, repeat count.

**Base time**: the time of a strike-1 trap ban: the trap rule's `banSeconds`, or `trapBanSeconds`. A range trap ban always lasts its base time.

**Forget time**: `strikeMemorySeconds` after a trap ban ends. Until then the table keeps the expired trap ban as strike history.

**Trap extension**: a trap rule match from an IP with its own live trap ban. It moves the ban end to now plus the ban's time. It is not a strike.
_Avoid_: re-ban, refresh.

**Range trap ban**: a trap ban on an IPv4 /24, /22, /20 or /18, set when enough trap-banned IPs fall in it: N, 2N, 4N or 8N for N = `rangeBanThreshold`.
_Avoid_: subnet ban, range ban (a ban is a rule).

**Pardon**: an `ip` rule with action `pardon` and a required `added`. It lifts each trap ban on a matching IP that was set before its `added`. A later trap ban on the same IP stays. It does not lift a ban.
_Avoid_: unban rule, whitelist.

**Static rule file**: the default rule file kept in a repo: key `static.jsonl` of ConfigMap `traefik/bantasy-static`, at `/etc/bantasy/static/static.jsonl`.

**Dynamic rule file**: the default rule file written at run time, by the bantasy CLI or another writer: key `dynamic.jsonl` of ConfigMap `traefik/bantasy-dynamic`, at `/etc/bantasy/dynamic/dynamic.jsonl`.

**Signal**: a rule with action `signal`. It is evidence for other tools. bantasy ignores it.
_Avoid_: report, hint.

**Foreign kind**: a kind that bantasy does not know, such as `email-domain`. bantasy ignores rules of a foreign kind, so other tools can keep their records in the same rule files.

**Writer**: a tool or person that adds, changes or removes rules in a rule file. The plugin reads rule files and is never a writer. The CLI, `cmd/bantasy`, is a writer.

**Target**: one rule file that the CLI reads or writes: a local file, or one key of one ConfigMap.
_Avoid_: destination, store.

**Address block**: a range of IP addresses that one registry record covers.
_Avoid_: netblock, subnet.

**Cause**: the `id` of the rule or signal that led to a rule or a trap ban. bantasy logs it and does not check it.
