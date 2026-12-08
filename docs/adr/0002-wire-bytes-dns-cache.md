# Store cached DNS responses as wire bytes instead of parsed messages

`DnsCache` used to store each entry as a parsed `hickory_proto::op::Message` together with its own `Arc<RouteRecord>`. Each `Message` held heap vectors and per-record allocations for names and `RData`, and every cache hit cloned the whole tree and serialized it back to DNS wire format. With 10,000 cached names, the cache held roughly 12 MB of heap and spent CPU re-encoding answers that only change their transaction ID, flags, question casing, and TTLs.

We now encode an upstream response to DNS wire bytes (`Box<[u8]>`) once on `store()`, alongside a flat table of byte offsets and original TTLs (`Box<[TtlField]>`) for every non-OPT resource record, the question's uncompressed wire length, and the response code. On a cache hit, `DnsCache` copies the wire buffer and patches the header ID, RD flag, AD flag (cleared on stale replies), question name casing, and 4-byte big-endian TTLs in place. Equal `RouteRecord` values are deduplicated across entries through a weak-reference interner so entries sharing a route share one `Arc<RouteRecord>` without keeping evicted routes alive.

## Considered Options

- **Keep `Message` in the cache and shrink its record allocations.** This would preserve `Router::resolve -> Result<Message>` everywhere, but `hickory_proto::op::Message` still owns multiple heap allocations per entry and still forces a full clone and binary encode on every cache hit.
- **Re-parse the wire packet on every cache hit to adjust TTLs.** Storing only `Box<[u8]>` would save the small `TtlField` slice, but walking compressed DNS names and resource records on every hit would trade away the hit-path speedup.
- **Store raw bytes and unconditionally send them without UDP size checks.** Reusing the existing relayed-message wire path (`Reply::Wire`) would skip standard truncation (`TC=1`) or apply relayed no-TC rules when a cached reply exceeds a non-EDNS client's 512-byte UDP limit. We instead distinguish cached standard replies (`Reply::CachedWire`) from relayed messages (`Reply::Wire`) so oversized cached UDP replies still truncate cleanly with `TC=1` and bare OPT.

## Consequences

- Cache hits skip `Message` cloning and binary serialization on the common path, doing a single buffer copy and in-place byte patches.
- `OPT` pseudo-records (record type 41) are excluded from the TTL patch table so EDNS extended rcodes, version, and flags (such as `DO`) are never overwritten during fresh countdowns or stale replies.
- Question name case is patched in place by copying the client's uncompressed label bytes over the stored QNAME of equal length, keeping DNS compression pointers intact. Unusual upstream responses without a matching uncompressed question fall back to decode, `reply_to`, and re-encode rather than failing.
- Oversized cached replies over UDP parse and truncate through the same `TC=1` path as freshly fetched replies; replies that fit the client's UDP limit, and all TCP replies, go out without re-parsing.
- `DnsCache::memory()` estimates wire bytes and TTL tables directly and counts each shared `Arc<RouteRecord>` once, keeping the dashboard's cache memory figure aligned with resident usage.
