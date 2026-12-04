# Response cache

Resolute caches upstream answers by query name, type, and class, kept apart by the DNSSEC DO and CD flags, then serves repeated queries locally until the TTL ends. The TTL is clamped by `[cache] min_ttl` / `max_ttl`, and `negative_ttl` applies to NXDOMAIN and to NOERROR with no answers. SERVFAIL and other errors are not cached.

## Sub-features

- `cache-hit` serves a repeated query from the cache without contacting an upstream.
- `cache-reply-shape` makes a cached reply a well-formed DNS response for the question asked.
- `optimistic-cache` (`[cache] optimistic = true`) answers from an expired entry right away as a stale answer, then refreshes it in the background.
- `request-coalescing`: with the cache on, identical queries (same cache key: name, type, class, DO and CD flags) that miss the cache while one of them is being asked upstream wait for that leading query and share its outcome.

## How to get to it (user POV)

- Query the same name and type twice while `[cache] enabled = true` (the default).

## Driving it with verify.sh

Preconditions:

- A fresh `$V launch`. `example.com` has not been queried yet.

- **Miss then hit.** Run `$V q cache-miss example.com A`. The log shows `[rule#1 domain:example.com] -> cloudflare`. Run `$V q cache-hit example.com A`. The log shows `example.com A [CACHE] => ...` with the same IPs, and no routing line.
- **Reply shape.** In the `cache-hit` evidence file, compare the dig header with the `cache-miss` header. A correct cached reply keeps `QUERY: 1`, the QUESTION SECTION, the `rd ra` flags, and the OPT record. Query again a few seconds later: the answer TTLs have gone down by about that many seconds.

## Optimistic cache

Launch with `OPTIMISTIC=1 $V launch` (add `WEB=1` to check the query log, `RATELIMIT=1` to make refreshes fail). Every entry is fresh for 5s (`max_ttl = negative_ttl = 5`), a stale answer carries TTL 7, and an entry answers for at most 10s after it expires. These journeys need waits between queries, so run them from a script in the background.

- **Stale then refreshed.** Query `example.com A`, wait 6s, and query again. dig shows every answer TTL as `7`, and its header flags lose `ad` (the first query, answered by Cloudflare, shows `qr rd ra ad`). The log shows `example.com A [STALE] => ...`, followed by `[REFRESH] example.com A [rule#1 domain:example.com] -> cloudflare ...`. A query 2s later shows `[CACHE]` with a TTL above 7.
- **Negative answers.** Do the same with a nonexistent `.cn` name: dig shows `NXDOMAIN` with the SOA TTL at `7`, and the log shows `[STALE] => NXDomain`.
- **One refresh at a time.** After the entry expires, send 5 queries for it at once (`dig ... &`, then `wait`). The log shows exactly one `[REFRESH]` line with at least 2 `[STALE]` lines before it. Queries that arrive after the refresh finished correctly show `[CACHE]`.
- **Past max age.** Query a name, wait 17s (5s fresh + 10s stale + margin), and query again. The log shows a routing line, not `[STALE]`.
- **A refresh restarts the entry's life.** Query, wait 6s (stale, refresh), wait 11s more, and query again. Past the first store's 15s it still answers `[STALE]` with the refreshed answer.
- **Failed refresh keeps the entry.** With `RATELIMIT=1`, expire `example.com`, then use up cloudflare and google with 5 parallel queries for new `*.example.org` names, and query `example.com`. It answers `[STALE]` with no `[REFRESH]` line, because the rate-limited refresh logs only at debug. The next query is `[STALE]` again and starts a refresh that now succeeds.
- **Query log.** With `WEB=1`, `$V sql 'SELECT name, cached, stale FROM queries'` shows `cached = 1, stale = 1` for stale answers, and no row for refreshes. `$V web /log` labels them `Stale cache`, followed by the route the cached answer was fetched by, and `$V web /` shows the `Stale answer rate` card.

## Request coalescing

Launch with `WEB=1 $V launch`. Pick a name nobody has asked in this run, such as `coalesce-<random>.cn` (rule #2, alidns answers NXDOMAIN) or a real uncached name.

- **One upstream query.** Send 10 identical queries at once: `for i in $(seq 10); do dig @127.0.0.1 -p <port> <name> A +tries=1 & done; wait`. The log shows exactly one routing line for the name, and each dig gets its own reply with the same answer. The other nine log `<name> A [COALESCED] => ...` or `<name> A [CACHE] => ...`: a dig that starts after the upstream answered hits the cache, which is correct. Pass when there is at least one `[COALESCED]` line and `[COALESCED]` plus `[CACHE]` lines make nine. A run with no `[COALESCED]` line proves nothing; repeat it with a name whose upstream is slower, such as a real uncached name under rule #1.
- **Query log and dashboard.** `$V sql "SELECT count(*), sum(coalesced), sum(cached), sum(upstream IS NOT NULL) FROM queries WHERE name = '<name>'"` shows `10|c|9-c|10`, with `c` the number of `[COALESCED]` lines: the coalesced rows carry the leading query's route, and the cache hits the route their cached answer was fetched by. `$V web /log` marks the coalesced rows with `Coalesced` and the hits with `Cache`; `$V web /` shows the `Coalesced rate` card. The upstream ranking counts the name once, the rule ranking `c + 1` times.
- **DNSSEC flags keep queries apart.** Send 5 queries for a new name with `+dnssec` and 5 without, all at once (`dnssec-<random>.cloudflare.com`, default route). The log shows two routing lines for the name, one per flag. The other eight are `[COALESCED]` or `[CACHE]` lines (a dig that starts after its flag's upstream answer hits the cache), with at least one `[COALESCED]`.
- **A plain answer does not answer a DNSSEC query.** On a fresh run, `$V q plain example.com A`, then `$V q signed example.com A +dnssec`. The second logs a routing line, not `[CACHE]`, and its answer has an `RRSIG` record. A third `+dnssec` query logs `[CACHE]` and still has the `RRSIG`. Use rule #1 (Cloudflare) for this: alidns returns no RRSIG even to `+dnssec`.
- **RD and the client's subnet keep queries apart.** `dig <new .cn name> +norec`, then the same name twice without `+norec`: the first two log routing lines, the third `[CACHE]`. On the default route (no ECS mode) the client's own ECS reaches the upstream: `www.taobao.com A` with `+subnet=1.2.3.0/24`, then `+subnet=5.6.7.0/24`, then the first again logs two routing lines (often with different answers) and then `[CACHE]`.
- **Only standard queries are shared.** 5 parallel `dig <new .cn name> SOA +opcode=update +tries=1` produce 5 `Failed to resolve query` warnings (alidns answers UPDATE with HTTP 500) and no `[COALESCED]` or `[CACHE]` line.
- **Cache off.** With `NOCACHE=1 $V launch`, the same 10 parallel queries produce 10 routing lines and no `[COALESCED]` line.

## Gotchas

- The readiness and doctor probes use unique `probe-*.invalid` names, so they never prime the cache for journey names.
- A record whose TTL is below `min_ttl` (default 60) stays cached for `min_ttl`, and a cached reply never shows a TTL below the entry's time left. To see the TTL 0 regression, query a name with a short TTL (such as `www.baidu.cn`, whose A record is often under 60s) and repeat it after the record's own TTL has run out but before 60s.
- A response with TTL 0 is not cached. A second query then shows a routing line again, which is correct behavior.
