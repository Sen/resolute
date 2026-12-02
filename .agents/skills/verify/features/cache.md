# Response cache

Resolute caches upstream answers by query name and type, then serves repeated queries locally until the TTL ends. The TTL is clamped by `[cache] min_ttl` / `max_ttl`, and `negative_ttl` applies to NXDOMAIN and to NOERROR with no answers. SERVFAIL and other errors are not cached.

## Sub-features

- `cache-hit` serves a repeated query from the cache without contacting an upstream.
- `cache-reply-shape` makes a cached reply a well-formed DNS response for the question asked.
- `optimistic-cache` (`[cache] optimistic = true`) answers from an expired entry right away as a stale answer, then refreshes it in the background.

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
- **Query log.** With `WEB=1`, `$V sql 'SELECT name, cached, stale FROM queries'` shows `cached = 1, stale = 1` for stale answers, and no row for refreshes. `$V web /log` labels them `Stale cache`, and `$V web /` shows the `Stale answer rate` card.

## Gotchas

- The readiness and doctor probes use unique `probe-*.invalid` names, so they never prime the cache for journey names.
- A record whose TTL is below `min_ttl` (default 60) stays cached for `min_ttl`, and a cached reply never shows a TTL below the entry's time left. To see the TTL 0 regression, query a name with a short TTL (such as `www.baidu.cn`, whose A record is often under 60s) and repeat it after the record's own TTL has run out but before 60s.
- A response with TTL 0 is not cached. A second query then shows a routing line again, which is correct behavior.
