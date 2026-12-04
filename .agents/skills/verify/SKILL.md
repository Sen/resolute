---
name: verify
description: Drive the Resolute DNS proxy (Rust, UDP/TCP DNS server forwarding to DoH/DoT upstreams) as a real DNS client with dig and capture proof. Use to confirm a change to routing rules, caching, EDNS Client Subnet, upstreams, or listening works end to end, to reproduce a resolution bug, or when a playbook asks for the project verify/driver skill. Works from both Claude Code (.claude/skills/verify) and Codex (.agents/skills/verify).
---

# Verify Resolute

Resolute is a DNS proxy. Users touch one surface: DNS queries sent to its listen address over UDP or TCP. Its second surface is its startup log, where every query is logged with the routing decision made for it. Prove behavior by sending real queries with `dig` and reading both the DNS answer and the log line that query produced.

All commands below run from the repo root. The canonical skill lives in `.agents/skills/verify/` (Codex). `.claude/skills/verify` is a symlink to it (Claude Code). Edit only the `.agents` copy.

Helper: `.agents/skills/verify/scripts/verify.sh` (alias `V` below):

```bash
V=.agents/skills/verify/scripts/verify.sh
```

## Launch

```bash
$V launch            # base config: 4 DoH rules, no DoT
DOT=1 $V launch      # also add a DoT upstream as rule #5 (see features/upstreams.md)
ECS_LOCAL=1 LOCAL_IP=120.76.1.1 $V launch  # google upstream uses "local" ECS (see features/edns-client-subnet.md)
WEB=1 $V launch      # add [web]: dashboard + query log on a free port from 18053 (see features/web.md)
WEB=1 WEB_USER=admin WEB_PASS=s3cret $V launch  # ...with Basic Auth
WEB=1 BROKEN=1 $V launch  # also add a last rule sending broken.test to an unreachable upstream
GEOCHECK=1 $V launch # add [default.geoip_check]: default answers with no CN address are asked again of cloudflare
STALL=1 $V launch    # add a last rule sending stalled.test to a DoT upstream that never replies
RATELIMIT=1 $V launch # cloudflare and google: max_qps = 2; rule #4 tries [cloudflare, google] (see features/upstreams.md)
NOCACHE=1 $V launch  # [cache] enabled = false (see features/cache.md, request coalescing)
GEOIP_UPDATE=25 $V launch  # GeoIP from a local HTTP server; the cached empty database is updated 25s after launch (see features/geoip-update.md)
```

What it does:

- Runs `cargo build -q` and uses `target/debug/resolute`.
- Creates `target/verify/run-<timestamp>/`, writes its own `config.toml` and `domains.txt` there, and points `target/verify/current` at it.
- Listens on `127.0.0.1:<port>` and `[::1]:<port>`. The port is the first free one from `15353` up (`PORT=N` changes the start).
- Reads GeoIP from the user's existing cache, read-only: `~/Library/Caches/resolute/Country.mmdb` on macOS, `~/.cache/resolute/Country.mmdb` on Linux. Override with `RESOLUTE_VERIFY_MMDB=/path/Country.mmdb`. If the file is missing, launch fails and says so.
- Needs outbound HTTPS to `223.5.5.5`, `1.1.1.1`, and `8.8.8.8` (and TCP 853 to `1.1.1.1` with `DOT=1`). It uses no proxies and does not download geosite lists.

Ready means usable. Launch prints `READY run=<dir> port=<port> pid=<pid>` only after both listener log lines appear and an uncached probe query (`probe-<random>.invalid`) has completed a full upstream round trip. If the process exits during startup, launch prints the server log and exits non-zero.

The generated config's rules, which every feature file refers to:

| # | Match | Upstream |
|---|-------|----------|
| 1 | `domain = ["example.com"]` | `cloudflare` (DoH 1.1.1.1) |
| 2 | `domain_suffix = [".cn"]` | `alidns` (DoH 223.5.5.5) |
| 3 | `domain_keyword = ["myaddr"]` | `google` (DoH 8.8.8.8, ECS `120.76.0.0/14`) |
| 4 | `domain_list_file` with `domain:example.org` and `full:www.example.net` | `cloudflare` (`["cloudflare", "google"]` with `RATELIMIT=1`) |
| 5 | only with `DOT=1`: `domain = ["one.one.one.one"]` | `cloudflare_dot` (DoT 1.1.1.1:853) |
| last two, only with `BROKEN=1` | `domain = ["broken.test"]`, then `domain = ["failover.test"]` | `broken` (DoH `127.0.0.1:1`, always refused), then `["broken", "cloudflare"]` |
| last two, only with `STALL=1` | `domain = ["stalled.test"]`, then `domain = ["stalled-failover.test"]` | `stalled` (DoT to a local tarpit that accepts TCP and never sends a byte; `stop` kills it), then `["stalled", "cloudflare"]` |
| default | anything else | `alidns` |

## Doctor

```bash
$V doctor
```

This check is read-only. It confirms that the recorded pid is alive, that the pid runs `resolute -c <this run>/config.toml`, and that the pid owns both UDP and TCP on the port. It also sends a fresh uncached probe that must resolve through an upstream. It prints `WARN` if `target/debug/resolute` was rebuilt after launch, because then you are testing old code: stop and launch again. Run doctor first whenever anything looks off.

## Drive

```bash
$V q <evidence-name> <dig args...>
```

`q` runs `dig @127.0.0.1 -p <port> <dig args...>` against the current run. It prints the dig transcript and then the server log lines that this query produced, and saves both to `evidence/<HHMMSS>-<evidence-name>.txt`. Any dig option passes through, for example `+tcp`, `AAAA`, `TXT`, `+short`.

The handle to assert on is the router's log line for each query:

```
<name> <TYPE> [rule#N <match_type>:<value>] -> <upstream> via <proxy|direct> [ECS:<subnet|none>] => <ip>(<country>), ...
<name> <TYPE> [default] -> <upstream> via direct [ECS:none] => ...
<name> <TYPE> [rule#N ...] -> <upstream> via <proxy|direct> (after <upstream>: <reason>, ...) [ECS:...] => ...
<name> <TYPE> [CACHE] => ...
<name> <TYPE> [COALESCED] => ...
```

`match_type` is one of `domain`, `domain_suffix`, `domain_keyword`, `domain_regexp`. It names the kind of entry that matched, whether it came from the rule itself or from one of its domain lists. `<value>` is the entry normalized: lowercase, with no leading or trailing dot (`.cn` logs as `cn`). When there are no A/AAAA answers, the part after `=>` is the response code, for example `NoError`.

For IPv6, query directly (`q` targets 127.0.0.1): `dig @::1 -p <port> example.com A`.

With `WEB=1`, `$V web <path> [curl args]` fetches a page from the run's web port (for example `$V web / -u admin:s3cret`), and `$V sql '<SELECT ...>'` reads the run's query log with `sqlite3 -readonly`. Both save their output as evidence.

`$V log` prints the whole server log with ANSI colors stripped. The raw `server.log` contains color codes, because `src/main.rs` forces ANSI on and ignores `NO_COLOR`.

Feature recipes: [features/README.md](features/README.md).

## Evidence

Everything for a run is kept in `target/verify/run-<timestamp>/`. This path is ignored by git through `/target`.

- `evidence/server.log` is the full server log.
- `evidence/<HHMMSS>-<name>.txt` holds one file per `q` call: the dig command, the full dig output, and the log lines it caused.
- `config.toml` and `domains.txt` are the exact configuration under test.

Proof standards:

- Send a real DNS query through the listener. Do not call router functions or rely on `cargo test` as proof of user behavior.
- Prove a route with both halves: the dig answer (status, answer section) **and** the log line naming the rule, upstream, and ECS for that query.
- Prove an upstream side effect from the upstream's own view where possible. Example: for ECS, Google's `o-o.myaddr.l.google.com TXT` echoes the subnet it received (features/edns-client-subnet.md).
- Before asserting a routing line, make sure the name was not already cached in this run. A cache hit logs `[CACHE]` and no rule. Probes use unique `.invalid` names, so they never warm the cache.
- A journey that fails is reported as failed, with its evidence file. Never edit the generated config to route around a failure.

## Cleanup

```bash
$V stop
```

This kills only the pid this run recorded, and only after checking that its command line points at this run's config. It never kills by process name. It deletes `pid`, removes the `current` link, and keeps the whole run directory as evidence. It warns if another process still holds the port. Run it after every failed attempt too. To stop an older run: `RUN=target/verify/run-<ts> $V stop`.

## Isolation

Each launch gets its own run dir, its own config, and the first free port, so several instances can run side by side. `q`, `doctor`, `log`, and `stop` act on `target/verify/current` (the latest launch) unless `RUN=<run dir>` is set. Never drive the user's own Resolute (for example one started with the repo's `config.toml`, often on port 53). It uses the user's proxies and is not the instance you started.
