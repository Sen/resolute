# Resolute verification map

This directory is the maintained source for verifying the user-facing behavior of Resolute. Read this index before you drive the app. Then use the matching feature file as the recipe.

## Baseline preconditions

- Run `V=.agents/skills/verify/scripts/verify.sh` and then `$V launch` from the repo root. The run is ready when it prints `READY`.
- Run `$V doctor`. Every line must be `ok`.
- The generated rules table is in `../SKILL.md` under Launch. The feature files refer to rules by those numbers.
- Never drive a Resolute instance that this run did not start.

## Driving conventions

- Send every query with `$V q <name> <dig args>` so that it is saved as evidence. Use raw `dig` only for paths that `q` cannot reach, such as `@::1`.
- Use a name that has not been queried in this run when you assert a routing line. A repeated name is served from the cache.
- Assert on the router log line format given in `../SKILL.md` under Drive, not on IP addresses. CDN answers change.

## Proof and skip reporting

- Record the dig answer and the log line from the same `q` evidence file.
- If a journey cannot run because it needs a proxy, a reachable upstream, or a GeoIP file, report the command you tried and the missing precondition. Do not report it as verified through a different path.
- Report a known product bug (see Gotchas) as a failure with its evidence file. Do not report it as a skip.

## Feature entry contract

Each feature file has an H1 title and one paragraph. It then has exactly these H2 sections, in order: `Sub-features`, `How to get to it (user POV)`, `Driving it with verify.sh`, `Gotchas`.

## Features

- [Serving DNS](./serving.md) covers UDP, TCP, the IPv4 and IPv6 listeners, and startup readiness.
- [Rule routing](./routing.md) covers exact, suffix, and keyword rules, local domain-list files, and the default fallback.
- [Response cache](./cache.md) covers cache hits for repeated queries and what a cached reply contains.
- [EDNS Client Subnet](./edns-client-subnet.md) covers the configured client subnet that is sent to an upstream.
- [Upstreams](./upstreams.md) covers DoH direct, DoT, and proxied upstreams.
- [Web dashboard and query log](./web.md) covers recording queries, the dashboard, the query log page, Basic Auth, and startup checks.
- [GeoIP update](./geoip-update.md) covers downloading a newer GeoIP database while running, switching to it, and keeping the current one when a download is broken.
