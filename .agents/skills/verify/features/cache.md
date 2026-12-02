# Response cache

Resolute caches upstream answers by query name and type, then serves repeated queries locally until the TTL ends. The TTL is clamped by `[cache] min_ttl` / `max_ttl`, and `negative_ttl` applies to NXDOMAIN and to NOERROR with no answers. SERVFAIL and other errors are not cached.

## Sub-features

- `cache-hit` serves a repeated query from the cache without contacting an upstream.
- `cache-reply-shape` makes a cached reply a well-formed DNS response for the question asked.

## How to get to it (user POV)

- Query the same name and type twice while `[cache] enabled = true` (the default).

## Driving it with verify.sh

Preconditions:

- A fresh `$V launch`. `example.com` has not been queried yet.

- **Miss then hit.** Run `$V q cache-miss example.com A`. The log shows `[rule#1 domain:example.com] -> cloudflare`. Run `$V q cache-hit example.com A`. The log shows `example.com A [CACHE] => ...` with the same IPs, and no routing line.
- **Reply shape.** In the `cache-hit` evidence file, compare the dig header with the `cache-miss` header. A correct cached reply keeps `QUERY: 1`, the QUESTION SECTION, the `rd ra` flags, and the OPT record. Query again a few seconds later: the answer TTLs have gone down by about that many seconds.

## Gotchas

- The readiness and doctor probes use unique `probe-*.invalid` names, so they never prime the cache for journey names.
- A record whose TTL is below `min_ttl` (default 60) stays cached for `min_ttl`, and a cached reply never shows a TTL below the entry's time left. To see the TTL 0 regression, query a name with a short TTL (such as `www.baidu.cn`, whose A record is often under 60s) and repeat it after the record's own TTL has run out but before 60s.
- A response with TTL 0 is not cached. A second query then shows a routing line again, which is correct behavior.
