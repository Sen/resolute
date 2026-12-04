# GeoIP update

A GeoIP database configured by `url` is downloaded again whenever the cached file reaches `update_interval_hours`, while Resolute keeps running. The new database is checked before anything uses it, then swapped in without a restart. A download that fails or is not a valid database keeps the current database and the cached file.

## Sub-features

- `geoip-update-swap` switches to the downloaded database while running: answers that logged `(??)` start logging countries.
- `geoip-update-broken` keeps the current database and the cached file when the download is not a MaxMind database, and logs a warning.

## How to get to it (user POV)

- Set `[geoip] url = "..."` and `update_interval_hours = N`, start `resolute -c <config>`, and leave it running for N hours.

## Driving it with verify.sh

Preconditions:

- The user's `Country.mmdb` cache exists (see `../SKILL.md` under Launch). It is copied into the run and served from a local HTTP server; nothing is downloaded from the internet.
- `GEOIP_UPDATE=SECS` starts the run's cache with an empty database (every address logs `??`) whose hourly update falls due SECS seconds after launch.

- **Swap.** Run `GEOIP_UPDATE=25 $V launch`, then `$V q before-update baidu.com A`: the answers log `(??)`. Wait until `$V log` shows `GeoIP database updated` (about SECS seconds after launch). Then `$V q after-update qq.com A` logs `(CN)`, and `cmp target/verify/current/geoip-cache/Country.mmdb target/verify/current/geoip-served/Country.mmdb` reports no difference. The pid is the same as at launch.
- **Broken download.** Run `$V stop`, then `GEOIP_UPDATE=8 GEOIP_BROKEN=1 $V launch`. After about 8 seconds `$V log` shows `WARN ... GeoIP update failed, keeping the current database: Not a MaxMind database`. A new query still answers and logs `(??)`, `cmp target/verify/current/geoip-cache/Country.mmdb target/verify/current/geoip-cache-initial.mmdb` reports no difference, and `geoip-cache/` holds only `Country.mmdb` (no temp file is left).

## Gotchas

- Use a name that was not queried before the update; a cached answer keeps the countries it was logged with.
- The next update after the first one is a full interval (one hour) later, so a run shows one update only.
- `$V stop` also stops the run's HTTP server (`geoip_pid`). The server's access log is `evidence/geoip-http.log`.
