# Response cache

Resolute caches upstream answers by query name and type, then serves repeated queries locally until the TTL ends. The TTL is clamped by `[cache] min_ttl` / `max_ttl`, and `negative_ttl` applies to NXDOMAIN.

## Sub-features

- `cache-hit` serves a repeated query from the cache without contacting an upstream.
- `cache-reply-shape` makes a cached reply a well-formed DNS response for the question asked.

## How to get to it (user POV)

- Query the same name and type twice while `[cache] enabled = true` (the default).

## Driving it with verify.sh

Preconditions:

- A fresh `$V launch`. `example.com` has not been queried yet.

- **Miss then hit.** Run `$V q cache-miss example.com A`. The log shows `[rule#1 domain:example.com] -> cloudflare`. Run `$V q cache-hit example.com A`. The log shows `example.com A [CACHE] => ...` with the same IPs, and no routing line.
- **Reply shape.** In the `cache-hit` evidence file, compare the dig header with the `cache-miss` header. A correct cached reply keeps `QUERY: 1`, the QUESTION SECTION, and the `rd ra` flags.

## Gotchas

- **Known bug (as of 2026-12-02):** `cache-reply-shape` fails. A cached reply comes back as `flags: qr; QUERY: 0, ... ADDITIONAL: 0`. It has no question section, no `rd`/`ra`, no authority or OPT record, and the TTLs are not decremented. Reason: `DnsCache::get` in `src/cache.rs` rebuilds the message from only the answers and the rcode. Report this journey as failed until that is fixed. Some stub resolvers reject replies that have no question.
- The readiness and doctor probes use unique `probe-*.invalid` names, so they never prime the cache for journey names.
- A response with TTL 0 is not cached. A second query then shows a routing line again, which is correct behavior.
