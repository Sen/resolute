# Resolute

Resolute is a DNS proxy that picks an upstream for each query by domain and GeoIP rules and forwards it over DoH or DoT, directly or through a proxy.

## Language

**Egress IP**:
The public address the internet sees for a connection: the user's own broadband address for a direct connection, or the proxy's `outbound_ip` for a proxied one.
_Avoid_: local IP, LAN IP

**ECS mode**:
Which address a query carries as EDNS Client Subnet: `none`, `local`, `proxy`, or a fixed subnet.
_Avoid_: EDNS client IP

**Local ECS mode**:
The ECS mode that sends the egress IP of the direct connection, as configured in `[default] local_ip`. It is never auto-detected.
_Avoid_: machine IP mode

**Proxy ECS mode**:
The ECS mode that sends the egress IP of the proxy the query goes through.

**Client**:
The address a query came from, with an IPv4-mapped IPv6 address read as plain IPv4.
_Avoid_: device, source

**Query record**:
What Resolute keeps about one answered query: who asked, what was asked, how it was routed, whether the cache answered, the reply, and how long it took. When the cache answered, the route is the one the cached answer was fetched by.
_Avoid_: query log entry, stat

**Query log**:
Every query record within the retention period, newest first and searchable by domain or client.
_Avoid_: history, stats database

**Dashboard**:
Totals and rankings computed from the query log over a time range; it keeps no data of its own.
_Avoid_: statistics, stats page

**GeoIP check**:
Asking a second upstream when a query that matched no rule gets A/AAAA answers from the default upstream and none of them is in the expected country. The second answer is the one returned.
_Avoid_: fallback, GeoIP routing

**GeoIP update**:
Downloading the GeoIP database again once the cached copy reaches its update interval, at startup or while running, and switching to it without a restart. A download that fails or is not a valid database changes nothing.
_Avoid_: GeoIP refresh (refresh belongs to the cache), reload

**Rate limit**:
The most queries per second Resolute sends to one upstream through one egress IP. Only queries actually sent count; cache answers do not.
_Avoid_: quota, QPS cap

**Upstream order**:
The upstreams a rule, the default, or the GeoIP check tries in turn for one query, until one answers.
_Avoid_: upstream list, fallback chain, fallback upstream

**Attempt**:
Sending a query to one upstream of its upstream order.
_Avoid_: try, request

**Attempt timeout**:
How long an attempt waits for a reply while a later upstream in its order is left to try. The last upstream in the order is not held to it.
_Avoid_: per-upstream timeout

**Overflow**:
Passing over an upstream in an upstream order without an attempt, because its rate limit is used up. When every upstream in the order overflows, the query gets SERVFAIL.
_Avoid_: skip, spillover, fallback

**Failover**:
Moving on to the next upstream in an upstream order because an attempt failed: no reply, no reply within the attempt timeout, or a SERVFAIL or REFUSED reply. NXDOMAIN and empty answers are answers, not failures.
_Avoid_: retry, fallback

**Optimistic cache**:
Answering from a cache entry whose TTL has run out, for a limited time after it expired, instead of making the client wait for an upstream. Off unless configured.
_Avoid_: prefetch (refreshing before expiry, which Resolute does not do), serve-stale

**Stale answer**:
A reply built from an expired cache entry under the optimistic cache. Every record in it carries a short fixed TTL so the client asks again soon.
_Avoid_: old answer, expired hit

**Leading query**:
Of identical queries arriving together, the one actually sent upstream.
_Avoid_: primary, owner

**Coalesced query**:
A client query that missed the cache while an identical query (same name, type, class, and DNSSEC DO and CD flags) was already being asked upstream, so it waited for that query's result instead of sending its own. It is a query record marked coalesced, carrying the leading query's route.
_Avoid_: dedup, pending request, duplicate request

**Background refresh**:
The upstream query a stale answer starts so the next client gets a fresh answer. It is routed, GeoIP-checked, and rate-limited like any query, but nobody waits for it and it is not a query record. At most one runs per cache entry; when it fails, the stale entry stays.
_Avoid_: prefetch, revalidation
