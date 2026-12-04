# Upstreams

Resolute forwards queries to named upstreams over DNS over HTTPS (`type = "doh"`) or DNS over TLS (`type = "dot"`). It connects directly or through a proxy that is set on the upstream, on the rule, or under `[default]`: HTTP, HTTPS, or SOCKS5 for DoH, SOCKS5 only for DoT. A route that would send a DoT upstream through any other proxy stops startup.

## Sub-features

- `upstream-doh-direct` resolves through a DoH URL with no proxy.
- `upstream-dot-direct` resolves through a DoT server and verifies its TLS hostname.
- `upstream-dot-reuse` keeps up to 4 idle DoT connections per upstream for 30 seconds and reuses them. A reused connection the server already closed is retried once on a new connection.
- `upstream-timeout` answers SERVFAIL when an upstream accepts the connection but never replies.
- `upstream-rate-limit` sends at most `max_qps` queries per second to an upstream (per upstream and proxy). An upstream over it is passed over without a query (overflow) and the next upstream in the rule's order is asked. When every upstream in the order is full, the query gets SERVFAIL.
- `upstream-failover` tries a rule's `upstream = [...]` list in order. A failed attempt (error, SERVFAIL, REFUSED, or no reply within `[server] attempt_timeout_ms`, default 2000) moves on to the next upstream. The last upstream gets the full 10 seconds. A non-standard query, such as an UPDATE (`nsupdate`), passes over rate-limited upstreams but goes to the first upstream it is sent to only; with `RATELIMIT=1`, use up cloudflare's 2 tokens with two different uncached names, such as `r1-$RANDOM.example.org` and `r2-$RANDOM.example.org`, and in the same second an UPDATE for zone `example.org` logs `-> google via direct (after cloudflare: rate limited)`.
- `upstream-proxy` sends upstream traffic through `[proxies.*]`. A rule-level `proxy` overrides the upstream's proxy.

## How to get to it (user POV)

- Define `[upstreams.<name>]` with `type`, `url`, or `server` + `hostname`, and optionally `proxy`. Then route a query to it.

## Driving it with verify.sh

Preconditions:

- Outbound HTTPS to `1.1.1.1`, `223.5.5.5`, and `8.8.8.8`. For DoT, TCP 853 to `1.1.1.1`.

- **DoH direct.** On the base launch, run `$V q doh example.com A`. The log shows `-> cloudflare via direct` with answers.
- **DoT direct.** Run `$V stop`, then `DOT=1 $V launch`, then `$V q dot one.one.one.one A`. Expected result: the log shows `[rule#5 domain:one.one.one.one] -> cloudflare_dot via direct` with `1.1.1.1`/`1.0.0.1` answers.
- **DoT connection reuse.** With `DOT=1`, query `one.one.one.one` with A, then AAAA, TXT, and NS within a few seconds. A cache miss on each type reaches `cloudflare_dot`. The first query opens the connection (about 400 to 600 msec). The later ones reuse it and are about one round trip faster. `lsof -nP -a -p $(cat target/verify/current/pid) -iTCP@1.1.1.1:853` shows one `ESTABLISHED` connection that stays open after the queries. Cloudflare closes an idle DoT connection after about 10 seconds. To see the retry, copy the run's config with `log_level = "debug"`, start the binary on another port, query, wait 12 seconds, and query again. The log shows `Reused DOT connection failed, retrying on a new one: early eof`, followed by the routing line.
- **Stalled upstream.** Run `$V stop`, then `STALL=1 $V launch`, then `$V q stall stalled.test A +time=15 +tries=1`. Expected result: `status: SERVFAIL` after about 10000 msec, and the log shows `Failed to resolve query: DOT query to 127.0.0.1:<port> timed out after 10s`. Repeat with `+tcp`.
- **Rate limit and overflow.** Run `$V stop`, then `WEB=1 RATELIMIT=1 $V launch`. Send six uncached queries to rule #4 in the same instant: `for i in 1 2 3 4 5 6; do dig @127.0.0.1 -p $(cat target/verify/current/port) +time=5 +tries=1 rl$RANDOM$i.example.org A & done; wait`. Expected result: in `$V log`, two lines with `[rule#4 domain_suffix:example.org] -> cloudflare via direct [ECS:none]`, two with `-> google via direct (after cloudflare: rate limited) [ECS:120.76.0.0/14]`, and the last two clients get `status: SERVFAIL`, with no `Failed to resolve query` warning. Then `$V sql "SELECT name, upstream, passed_over, rate_limited, rcode, error FROM queries WHERE name LIKE 'rl%'"` shows the same split, with `rate_limited = 1` only on the two SERVFAIL rows, and `$V web /` lists only four queries under cloudflare and google. After one second, the next query goes to cloudflare again.
- **Failover on error.** Run `$V stop`, then `WEB=1 BROKEN=1 $V launch`, then `$V q failover failover.test A`. Expected result: `status: NXDOMAIN` from cloudflare, and the log shows `[rule#6 domain:failover.test] -> cloudflare via direct (after broken: error) [ECS:none] => NXDomain`. `$V sql "SELECT upstream, passed_over, rcode FROM queries WHERE name = 'failover.test'"` shows `cloudflare|broken: error|NXDomain`. `$V q broken broken.test A` still gets SERVFAIL: one upstream means no failover.
- **Failover on timeout.** Run `$V stop`, then `STALL=1 $V launch`, then `$V q stalled-failover stalled-failover.test A +time=15 +tries=1`. Expected result: `status: NXDOMAIN` after about 2000 msec plus cloudflare's round trip (not 10000), and the log shows `-> cloudflare via direct (after stalled: timeout)`.
- **Leftover fallback.** Copy the run's config, add `fallback = "google"` under `[upstreams.cloudflare]`, and start the binary on it. Expected result: it exits at once with `Upstream 'cloudflare' sets fallback, which was removed; list the upstreams in order in the rule's upstream instead`.
- **Proxy.** This needs a working proxy that you are allowed to use. Copy `target/verify/current/config.toml`, add `[proxies.p]` with `url` and `outbound_ip`, set `proxy = "p"` on one upstream, and start the binary yourself on a new port. The log line shows `via p`. The base launch has no proxy, so report this journey as skipped with that precondition unless the user provides one.

## Gotchas

- The repo's own `config.toml` (gitignored) points at the user's LAN proxies. Never launch it for verification.
- An upstream that cannot be reached produces no DNS reply at all. See Gotchas in `serving.md`.
