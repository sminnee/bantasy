# bantasy

bantasy is a Traefik middleware plugin that blocks requests by rules in JSONL files. Each rule matches a client IP, a path, a user-agent or a referrer. Any tool can add a rule by appending one line to a rule file. bantasy reloads the files when they change, skips expired rules, and can trap-ban the client IP of a request that matches a trap rule, in the style of fail2ban. The homepage is [bantasy.sminn.ee](https://bantasy.sminn.ee/).

The rule model is the contract for every tool that reads or writes the files: [ADR 0001](docs/adr/0001-rule-model.md). The terms are in [CONTEXT.md](CONTEXT.md).

## Rules

A rule file holds one JSON rule per line:

```jsonl
{"id": "ops:203.0.113.7", "kind": "ip", "match": "203.0.113.7", "reason": "credential stuffing", "source": "ops", "expires": "2026-11-16T03:00:00Z"}
{"id": "repo:php-probe", "kind": "path", "match": "(?i)\\.php($|\\?)", "action": "ban-ip", "banSeconds": 86400, "reason": "PHP scanner", "source": "repo"}
{"id": "repo:office", "kind": "ip", "match": "198.51.100.0/24", "action": "allow", "reason": "office egress", "source": "repo"}
{"id": "repo:badbot", "kind": "user-agent", "match": "BadBot", "reason": "scraper", "source": "repo"}
{"id": "smartypants:email-domain:spam.example", "kind": "email-domain", "match": "spam.example", "action": "signal", "source": "smartypants"}
```

| Kind | Match |
|---|---|
| `ip` | IPv4 or IPv6 address or CIDR prefix. |
| `path` | Go regular expression on the decoded path, plus `?` and the raw query when there is one. |
| `user-agent` | Case-insensitive substring of `User-Agent`. |
| `referrer` | Case-insensitive substring of `Referer`. |

| Action | Effect |
|---|---|
| `block` (default) | Return the block response. |
| `allow` | Pass the request. An allow rule beats every other rule and every trap ban. |
| `ban-ip` | Block, and give the client IP a trap ban for `banSeconds` (default: `trapBanSeconds`). An `ip` rule with `ban-ip` only blocks. |
| `pardon` | Lift the trap bans on a matching IP that were set before `added`. Only kind `ip`; `added` is required. See "Trap bans". |
| `signal` | None. The rule is evidence for other tools. |

bantasy ignores a rule of a kind or action it does not know, such as kind `email-domain` or action `smartypants:block-signup`. Other tools can keep their records in the same files.

Optional fields: `id`, `cause` (the `id` of the rule or signal that led to this rule), `reason`, `source`, `added` and `expires` (RFC 3339). The ADR lists every field.

### Evaluation order

1. Allow rules of every kind.
2. `ip` rules.
3. Trap bans. A pardon lifts a trap ban here, and evaluation goes on to step 4. A `ban-ip` match beats a range trap ban: the IP gets its own trap ban.
4. `path`, then `user-agent`, then `referrer` rules.

The first match decides.

An allow rule on `user-agent` or `referrer` matches a value that any client can send. A client that copies an allowed user-agent skips every ban, including IP bans and trap bans. Prefer `ip` allow rules.

### Reload, expiry and bad lines

- The first request after `reloadSeconds` checks the mtime and size of each file. bantasy reparses only a changed file. Other requests use the current rules while it does so.
- A rule stops matching at its `expires` time, with no file change.
- At start, bantasy logs one info line per rule file, `reading rule file`, with `(default)` when `files` is empty. A missing file has no rules, and bantasy logs one warning at its first check, so an unmounted ConfigMap is visible in the log. A file that cannot be read keeps its previous rules, and bantasy logs an error.
- Bad lines and a last line with no newline follow the reader rules in the ADR. bantasy logs a warning with the file and line number for each bad line.

## Report a bad actor

Append a rule. A tool that is sure appends a ban with an `expires`:

```sh
echo '{"kind":"ip","match":"203.0.113.7","reason":"sign-up abuse","source":"smartypants","cause":"smartypants:email-domain:spam.example","expires":"2026-11-16T03:00:00Z"}' >> bans.jsonl
```

A tool that has only evidence appends a `signal` rule instead. A ConfigMap cannot be appended to. To write a rule to a ConfigMap, use the CLI.

## CLI

`cmd/bantasy` is a writer. It adds, removes, lists and prunes rules in rule files and ConfigMap keys, unbans IP addresses, checks local rule files, and looks up who holds an IP address. It ships with the plugin's git tags.

Install the latest release:

```sh
go install github.com/sminnee/bantasy/cmd/bantasy@latest
```

`@latest` is the highest release tag. To pin a release, put its tag in place of `latest`. Run the same command again to upgrade. `go version -m "$(command -v bantasy)"` shows the installed version.

```
bantasy [global flags] <command> [args] [flags]

add <kind> <match>... --reason <text> [--action <a>] [--ttl 30m|24h|7d|never]
                      [--cause <id>] [--source <s>] [--id <id>]
remove <id>...
remove <kind> <match>... [--source <s>]
unban <ip|cidr>... [--ttl 30m|24h|7d|never] [--reason <text>] [--cause <id>]
                   [--source <s>]
list
prune
check <file>...
ipinfo <address>
```

Examples:

```sh
bantasy add ip 203.0.113.7 --reason "credential stuffing"
bantasy add user-agent BadBot --reason scraper --ttl 7d
bantasy remove ops:ip:203.0.113.7
bantasy unban 203.0.113.7
bantasy --file bans.jsonl list
bantasy check patterns.jsonl
bantasy ipinfo 104.248.12.56
```

### Targets

A target is one rule file: a local file or one ConfigMap key.

| Flag | Target |
|---|---|
| `--file <path>` | A local file. A missing file reads as empty. A write replaces the file with one rename. There is no conflict check: the last writer wins. |
| `--configmap <namespace>/<name>:<key>` | One key of a ConfigMap. The CLI uses `kubectl`. A missing ConfigMap reads as empty, and a write creates it. |
| `--context <name>` | The kubectl context for each ConfigMap target. The default is kubectl's current context. |

`--file` and `--configmap` are repeatable, but each ConfigMap can be named once, and the global flags can go anywhere on the command line. With neither flag, writes go to `traefik/bantasy-dynamic:dynamic.jsonl`. `list` reads that target and `traefik/bantasy-static:static.jsonl`. A pod can mount a ConfigMap only from its own namespace, so the defaults are in `traefik`. Every argument after `--` is positional, for a match that starts with `-`.

A write goes to each target in turn. `list` shows each rule once per target that holds it, with the target name.

### Commands

- `add` writes one rule per match. The id is `<source>:<kind>:<match>`, or `--id` for one match. When a target already holds a rule with that id, `add` replaces that line and keeps its `added` time.
- `remove <id>...` applies when the first argument holds `:`. `remove <kind> <match>...` removes the rule with the id that `add` gives. A rule with the same match and another id belongs to another writer, so `remove` does not touch it. `remove` fails and writes nothing when no target holds one of the rules.
- `unban` undoes a ban on each match.
  - It removes each ban with the same match, of any id. Unlike `remove`, it also removes the bans of other writers, because such a ban would still block the IP. `203.0.113.7` and `203.0.113.7/32` are the same match. It prints the id of each removed ban.
  - It writes a pardon with id `<source>:pardon:<match>` and `added` set to the current time, to the nanosecond. A second `unban` replaces the pardon with a new `added`.
  - It takes any IP address or CIDR, including the non-public and wide ranges that `add` refuses: a trap can ban any client IP, and a pardon never blocks.
  - `--ttl` defaults to 24h, as for `add ip`. `--reason` is optional.
  - After the write, it prints a warning to stderr for each unexpired `ip` rule that still blocks part of the match: a trap rule, a wider ban, or a rule in the static rule file. With no `--file` or `--configmap`, it also reads `traefik/bantasy-static:static.jsonl` for this check. A warning does not change the exit code.
  - `unban` is the only command that writes a pardon: `add --action pardon` is refused.
- `list` prints the target, id, kind, match, action, source, cause and expiry of each rule. An expiry is `-` for none and `expired` when past.
- `prune` drops expired rules.
- `check` reads local files only. It prints `file:line: reason` for each line that bantasy cannot load, including a last line that does not parse.
- `ipinfo` asks RDAP (Registration Data Access Protocol) at `https://rdap.org` for the address block of a public address.
  - It prints the block's CIDRs, name, country, organisation and abuse email, then an `add ip` command that bans the block.
  - A CIDR that `add` refuses (see the `ip` row below) is marked `(too wide for add)` or `(not public, not for add)`, and left out of the command.
  - When ARIN answers with an ERX record, such as `RIPE-ERX-…`, `ipinfo` asks the named registry.
  - The data shows the registrant. It does not show the location, or the customer of a hosting provider.
  - `ipinfo` takes no global flags.

Each write edits only the lines of its own rules. Every other line keeps its exact text, including bad lines and the rules of other writers. Each write also drops expired rules of any writer, and ends each line with a newline. Blank lines drop.

Exit codes: 0 done, 1 refused or failed, 2 bad command line.

### Defaults and checks

`--source` defaults to `ops`. `--reason` is required. `--ttl` defaults to `24h` for `ip` and to no expiry for other kinds; `--ttl never` gives a permanent rule. `--action` is `block` (default), `allow`, `ban-ip`, `signal` or a third-party `<source>:<name>`.

`add` and `remove` check each match before the first read, so one bad match writes nothing:

| Kind | Check | Stored match |
|---|---|---|
| `ip` | An address or CIDR. Not in a non-public range (private, CGNAT, loopback, link-local, multicast, documentation, reserved). No wider than /16 for IPv4 or /32 for IPv6. | The masked prefix. One address is stored bare. |
| `path` | A Go regular expression. | As given. |
| `user-agent`, `referrer` | 4 to 200 characters after trim, with no control character. | Trimmed, case kept. |
| `email-domain` | A domain of two or more labels. | Lower-case, with no trailing dot. |

The id has the match in lower case for `user-agent`, `referrer` and `email-domain`, so a change of case keeps the id.

### Conflicts

The CLI reads each ConfigMap, then writes it back with `kubectl replace` and the `resourceVersion` it read. When another writer changed the ConfigMap in between, the API server refuses the write. The CLI then stops with an error that names the target, and writes no more targets. The targets before it stay written. Run the command again. A create that finds the ConfigMap already there is a conflict too.

### A wrapper for one cluster

Pin the context in a script:

```sh
#!/bin/sh
exec go run github.com/sminnee/bantasy/cmd/bantasy@latest --context prod-cluster "$@"
```

To make each run use the same code, put a release tag in place of `latest`.

The script uses the default targets. Do not pin both ConfigMaps with `--configmap`: then `add` writes to both.

## Trap bans

A `ban-ip` match blocks the request and bans the client IP for `banSeconds`, or for `trapBanSeconds`. This is the base time. A repeat trap ban on the same IP lasts longer (see "Repeat trap bans"). The ban is held in memory. Each Traefik pod has its own trap-ban table, and a restart clears it.

The table holds at most `trapBanMax` entries: live trap bans, range trap bans and strike history. When it is full, bantasy first drops the entries past their forget time, then all strike history (at most once a minute). When it is still full, it drops one trap ban on one IP, or a range trap ban when no trap ban on one IP is left.

A trap ban holds one exact address, or one IPv4 prefix (a range trap ban, below). An IPv6 client can move to another address in its own /64 and escape it.

For each trap ban, bantasy logs one JSON line to stdout. `bantasy.ban.strikes` is the strike count, and `bantasy.ban.seconds` is the ban's own time:

```json
{"otel.scope.name":"bantasy","event.name":"bantasy.trap","bantasy.middleware":"bantasy@file","client.address":"192.0.2.20","url.path":"/index.php","url.query":"x=1","bantasy.rule.id":"repo:php-probe","bantasy.rule.reason":"PHP scanner","bantasy.ban.strikes":1,"bantasy.ban.seconds":86400,"bantasy.ban.expires":"2026-11-16T03:00:00Z"}
```

A banned IP that matches a trap rule again is blocked, and its ban end moves to at least now plus the ban's own time. This is not a new strike, so the time does not double. A bot that probes all day stays banned until it stops for one full ban time. bantasy logs a `bantasy.trap_extend` line instead of a trap line. `bantasy.rule.id` is the trap rule that matched, and `bantasy.cause` is the trap rule of the ban:

```json
{"otel.scope.name":"bantasy","event.name":"bantasy.trap_extend","bantasy.middleware":"bantasy@file","client.address":"192.0.2.20","url.path":"/wp-login.php","bantasy.rule.id":"repo:wp-probe","bantasy.cause":"repo:php-probe","bantasy.ban.strikes":1,"bantasy.ban.seconds":86400,"bantasy.ban.expires":"2026-11-16T05:00:00Z"}
```

To undo a trap ban, run `bantasy unban 192.0.2.20`. It writes a pardon to the dynamic rule file, with `added` set to the current time:

```jsonl
{"id":"ops:pardon:192.0.2.20","kind":"ip","match":"192.0.2.20","action":"pardon","source":"ops","added":"2026-11-15T03:00:00.123456789Z","expires":"2026-11-16T03:00:00.123456789Z"}
```

At the next request from the IP, bantasy removes each trap ban set before `added`, and logs a `bantasy.pardon` line with the pardon's `id` in `bantasy.rule.id` and the trap rule's `id` in `bantasy.cause`. A later trap rule match bans the IP again, so you can test a trap more than once. A pardon with an `added` more than 5 minutes after the pod's clock lifts nothing, and bantasy logs a warning when it loads. A pardon does not lift a ban, so `unban` also removes the bans with the same match. [ADR 0002](docs/adr/0002-pardon-and-default-rule-files.md) gives the reasons.

To make a trap ban shared and lasting, an external writer can turn the trap line into a ban in a rule file, with the rule field `cause` set to the trap rule's `id`.

### Repeat trap bans

Each strike on an IP lasts twice as long as its last trap ban, up to `trapBanCapSeconds` (default 32 days). With a 24-hour base, the strikes last 1, 2, 4, 8, 16, then 32 days. With the 8-hour default base, the eighth strike is capped at 32 days. A strike never lasts less than the base time of its trap rule.

bantasy keeps an expired trap ban as strike history until its forget time: `strikeMemorySeconds` (default 30 days) after the ban ends. A trap ban after the forget time is strike 1 again, at the base time. `strikeMemorySeconds: 0` turns doubling off.

A pardon also resets the doubling, even for a ban that already expired. The next trap ban on the IP is strike 1.

The strike history is per pod, in memory:

- A Traefik restart clears it. The next trap ban on each IP is strike 1.
- Each pod counts only its own trap bans. With several pods, an IP doubles at a different rate on each.
- A shared IP, such as a NAT or a mobile carrier, doubles for its real users too. The cap limits this. `bantasy unban` resets it, and an allow rule is the lasting fix.

### Range trap bans

A swarm of bots can use many IPs in one network. With `rangeBanThreshold` set to N, bantasy trap-bans a whole IPv4 prefix when enough live trap bans fall in it:

| Prefix | Trap-banned IPs needed |
|---|---|
| /24 | N |
| /22 | 2N |
| /20 | 4N |
| /18 | 8N |

The threshold doubles at each level, so a narrow prefix reaches its threshold first. An expired trap ban does not count. The default is `3`. `0` sets no range trap bans. IPv6 addresses set none. A range trap ban blocks every IP in the prefix. It lasts the base time of the trap rule that set it off, and never doubles. It is an entry in the same table.

A trap or trap extension from an IP inside a live range trap ban also moves the end of each live range trap ban that holds the IP, to at least now plus that range trap ban's own time. So a swarm stays out until the whole prefix stops trapping for one base time. bantasy logs one `bantasy.range_extend` line for each range trap ban it moves. A probing swarm can write up to four range-extend lines per trapped request.

Each pod counts only the trap bans in its own table. With several pods, each pod reaches the threshold later.

A range trap ban also blocks real users who share the prefix, for example behind Cloudflare WARP or iCloud Private Relay. An allow rule passes them, and it is the lasting fix. A pardon of any IP in the prefix lifts the whole range trap ban: `bantasy unban <ip>` lifts it at that IP's next request. When that IP also has its own trap ban, the first request lifts the IP's trap ban and the next request lifts the range trap ban. The next trap in the prefix can set a new range trap ban, and the pardon does not lift it.

For each range trap ban, bantasy logs one line. `client.address` is the IP that reached the threshold, `url.path` and `url.query` are its request, and `bantasy.ban.ips` is the number of trap-banned IPs in the prefix:

```json
{"otel.scope.name":"bantasy","event.name":"bantasy.range_trap","bantasy.middleware":"bantasy@file","client.address":"104.28.219.200","url.path":"/wp-login.php","bantasy.ban.range":"104.28.219.0/24","bantasy.ban.ips":4,"bantasy.rule.id":"repo:php-probe","bantasy.ban.seconds":86400,"bantasy.ban.expires":"2026-11-16T03:00:00Z"}
```

A range-extend line has the same fields, except `bantasy.ban.ips`. `bantasy.rule.id` is the trap rule that the request matched, and `bantasy.ban.expires` is the new end.

## Log lines

bantasy logs one JSON object per line to stdout. It leaves out fields with an empty value.

Each blocked request writes one line, and its `event.name` says what happened. A change of ban state writes extra lines. Every line of a request has `client.address`, `url.path` and `url.query`.

| `event.name` | When | Ban effect | Logged with `logBlocks: false` |
|---|---|---|---|
| `bantasy.trap` | The request matched a trap rule. | New trap ban: the base time, or doubled for a repeat. | Yes |
| `bantasy.trap_block` | A trap ban blocked the request. The request matched no trap rule. | None. | No |
| `bantasy.trap_extend` | A banned IP matched a trap rule again. | The ban end moves to now plus the ban's time. No new strike. | Yes |
| `bantasy.block` | A rule blocked the request: an `ip` ban, a `path`, `user-agent` or `referrer` block rule, or a trap rule when the client IP is not valid. | None. | No |
| `bantasy.range_trap` | A trap pushed an IPv4 prefix over the threshold. Extra line. | New range trap ban. | Yes |
| `bantasy.range_extend` | A trap or trap extension came from an IP in a live range trap ban. One extra line per range trap ban moved. | The range end moves to now plus its base time. | Yes |
| `bantasy.pardon` | A pardon lifted a trap ban. Extra line. | The ban and its strikes are cleared. | Yes |

A block:

```json
{"otel.scope.name":"bantasy","event.name":"bantasy.block","bantasy.middleware":"bantasy@file","bantasy.rule.kind":"ip","bantasy.rule.match":"203.0.113.7","bantasy.rule.id":"ops:203.0.113.7","bantasy.cause":"smartypants:email-domain:spam.example","bantasy.rule.reason":"sign-up abuse","bantasy.rule.source":"ops","client.address":"203.0.113.7","url.path":"/signup","url.query":"ref=ad"}
```

A trap-block line has the trap rule's `id` in `bantasy.cause` and the ban end in `bantasy.ban.expires`. It has no `bantasy.rule.id`, `bantasy.rule.kind` or `bantasy.rule.match`. A block by a range trap ban also has the prefix in `bantasy.ban.range`:

```json
{"otel.scope.name":"bantasy","event.name":"bantasy.trap_block","bantasy.middleware":"bantasy@file","client.address":"192.0.2.20","url.path":"/","bantasy.cause":"repo:php-probe","bantasy.rule.reason":"PHP scanner","bantasy.ban.expires":"2026-11-16T03:00:00Z"}
```

The trap, trap-extend, range-trap and range-extend lines are shown under "Trap bans".

A pardon:

```json
{"otel.scope.name":"bantasy","event.name":"bantasy.pardon","bantasy.middleware":"bantasy@file","client.address":"192.0.2.20","bantasy.rule.id":"ops:pardon:192.0.2.20","bantasy.cause":"repo:php-probe"}
```

A pardon that lifts a range trap ban also has the prefix in `bantasy.ban.range`.

A rule-file problem or load result has `severity_text` (`INFO`, `WARN` or `ERROR`), `file.path` and `body`.

### Field names

Field names follow the [OpenTelemetry semantic conventions](https://opentelemetry.io/docs/specs/semconv/) where one exists. Fields that only bantasy uses have the `bantasy.` prefix. `url.path` is the path as sent, and `url.query` is the query with no `?`. In `url.query`, the value of each `AWSAccessKeyId`, `Signature`, `sig` and `X-Goog-Signature` parameter is `REDACTED`.

Earlier versions used other names. Change saved log queries, dashboards and alerts as follows:

| Old | New |
|---|---|
| `plugin` | `otel.scope.name` |
| `event` (`block`, `trap`, `range-trap`, `pardon`) | `event.name` (`bantasy.block`, `bantasy.trap`, `bantasy.range_trap`, `bantasy.pardon`) |
| `middleware` | `bantasy.middleware` |
| `clientIp` | `client.address` |
| `uri` | `url.path` and `url.query` |
| (none on trap and range-trap lines) | `url.path` and `url.query` |
| `id`, `kind`, `match`, `reason`, `source` | `bantasy.rule.id`, `bantasy.rule.kind`, `bantasy.rule.match`, `bantasy.rule.reason`, `bantasy.rule.source` |
| `cause` | `bantasy.cause` |
| `action` (`block`, `ban-ip`, `trap-ban`) | none: `event.name` (`bantasy.block`, `bantasy.trap`, `bantasy.trap_block`) |
| `banSeconds`, `expires` | `bantasy.ban.seconds`, `bantasy.ban.expires` |
| `range`, `ips` | `bantasy.ban.range`, `bantasy.ban.ips` |
| `level` (`info`, `warn`, `error`) | `severity_text` (`INFO`, `WARN`, `ERROR`) |
| `file`, `msg` | `file.path`, `body` |

## Configuration

| Key | Default | Meaning |
|---|---|---|
| `files` | the static and dynamic rule files | Paths of rule files. Empty: `/etc/bantasy/static/static.jsonl` and `/etc/bantasy/dynamic/dynamic.jsonl`. A list replaces the default. |
| `reloadSeconds` | `10` | Time between file checks. `0` checks on every request. |
| `statusCode` | `403` | Status of the block response. |
| `body` | `""` | Plain-text body of the block response. |
| `clientIpHeader` | `""` | Header that holds the client IP, such as `X-Real-Ip`. It must hold one value that a trusted proxy sets. bantasy uses its first comma-separated value. Empty, missing or bad: bantasy uses the request's remote address. |
| `logBlocks` | `true` | Log `bantasy.block` and `bantasy.trap_block` lines. Other lines are always logged. |
| `trapBanSeconds` | `28800` (8 hours) | Trap-ban time for a `ban-ip` rule with no `banSeconds`. |
| `trapBanMax` | `10000` | Maximum entries in the trap-ban table. |
| `rangeBanThreshold` | `3` | Trap-banned IPs in one IPv4 /24 that set a range trap ban on it. `0` sets none. See "Range trap bans". |
| `trapBanCapSeconds` | `2764800` (32 days) | The longest time that doubling gives a trap ban. See "Repeat trap bans". |
| `strikeMemorySeconds` | `2592000` (30 days) | How long after a trap ban ends the next one on the IP still doubles. `0` turns doubling off. |

The block response always has `Cache-Control: no-store`, so a CDN that obeys origin cache headers does not cache a block.

All Middlewares with the same `files`, `reloadSeconds`, `trapBanMax`, `rangeBanThreshold`, `trapBanCapSeconds` and `strikeMemorySeconds` share one rule set and one trap-ban table. A trap on one route bans the IP on all of them.

Traefik replaces `X-Real-Ip` with the remote address unless the entry point trusts the sender. Behind a CDN, set `forwardedHeaders.trustedIPs` on the entry point to the CDN's ranges. Do not use `X-Forwarded-For`: its first value is whatever the client sent.

## Kubernetes example

Two ConfigMaps in the `traefik` namespace, with the default names: `bantasy-static` holds the static rule file, kept in a repo. `bantasy-dynamic` holds the dynamic rule file, which people and the CLI write.

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: bantasy-static
  namespace: traefik
data:
  static.jsonl: |
    {"id":"repo:php-probe","kind":"path","match":"(?i)\\.php($|\\?)","action":"ban-ip","reason":"PHP scanner","source":"repo"}
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: bantasy-dynamic
  namespace: traefik
data:
  dynamic.jsonl: ""
```

Traefik Helm chart values:

```yaml
experimental:
  plugins:
    bantasy:
      moduleName: github.com/sminnee/bantasy
      version: vX.Y.Z # a release tag of this repo
volumes:
  - name: bantasy-static
    mountPath: /etc/bantasy/static
    type: configMap
  - name: bantasy-dynamic
    mountPath: /etc/bantasy/dynamic
    type: configMap
```

Middleware:

```yaml
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: bantasy
  namespace: traefik
spec:
  plugin:
    bantasy:
      clientIpHeader: X-Real-Ip
```

The Middleware sets no `files`, so bantasy reads the two default paths.

The kubelet updates a mounted ConfigMap within about a minute of a write. bantasy picks up the change at its next check.

## Development

```sh
make lint test yaegi_test
make race   # needs a C compiler
```

`yaegi_test` runs the test suite in Yaegi, the Go interpreter that Traefik uses to run plugins. The plugin must use only the Go standard library. The CLI in `cmd/bantasy` is compiled Go, and Yaegi never loads it.
