# An upstream order on the route replaces the fallback on the upstream

A query used to move to another upstream only when its upstream's rate limit was used up (an overflow to the upstream's `fallback`), and a query that failed or timed out got SERVFAIL. Proxied upstreams fail now and then, and clients saw those failures. To add failover, we made `upstream` in a rule, `[default]`, and `[default.geoip_check]` an ordered list, and removed `fallback` from upstreams. One order now covers both cases: an upstream over its rate limit is passed over without a query, and a failed attempt moves on to the next upstream. That leaves one concept to learn instead of two orders nested inside each other.

## Considered Options

- **Keep `fallback` for rate limits and add a list for failures.** It kept old configs working, but a query would then follow a fallback chain inside each list entry, and readers would need two kinds of order to predict where a query goes.
- **Switch the whole route (upstream, proxy, and ECS together) on failure.** That would survive a failing proxy better. We rejected it because the user has few proxies, and a new connection to another upstream through the same proxy already gets past most proxy hiccups.
- **Hedged or parallel queries.** Asking a second upstream before the first has failed, or several at once, answers faster but sends more queries. We left it for later as another way to walk the same order.

## Consequences

- Configs that set `fallback` fail at startup with a message that points to the list form. An upstream's overflow partner is no longer global: every rule that uses `alidns` lists `dnspod` after it itself.
- An overflowed query used to take the fallback upstream's own proxy and ECS. Now every upstream in a rule's order takes the rule's `proxy` and `edns_client_ip` when the rule sets them.
- Only an attempt with a later upstream left to try is held to the attempt timeout. The last upstream keeps the upstream's own 10 seconds, so a slow answer still reaches clients that ask again and coalesce onto it.
