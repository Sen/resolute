# Upstreams

Resolute forwards queries to named upstreams over DNS over HTTPS (`type = "doh"`) or DNS over TLS (`type = "dot"`). It connects directly or through an HTTP, HTTPS, or SOCKS5 proxy that is set on the upstream, on the rule, or under `[default]`.

## Sub-features

- `upstream-doh-direct` resolves through a DoH URL with no proxy.
- `upstream-dot-direct` resolves through a DoT server and verifies its TLS hostname.
- `upstream-proxy` sends upstream traffic through `[proxies.*]`. A rule-level `proxy` overrides the upstream's proxy.

## How to get to it (user POV)

- Define `[upstreams.<name>]` with `type`, `url`, or `server` + `hostname`, and optionally `proxy`. Then route a query to it.

## Driving it with verify.sh

Preconditions:

- Outbound HTTPS to `1.1.1.1`, `223.5.5.5`, and `8.8.8.8`. For DoT, TCP 853 to `1.1.1.1`.

- **DoH direct.** On the base launch, run `$V q doh example.com A`. The log shows `-> cloudflare via direct` with answers.
- **DoT direct.** Run `$V stop`, then `DOT=1 $V launch`, then `$V q dot one.one.one.one A`. Expected result: the log shows `[rule#5 domain:one.one.one.one] -> cloudflare_dot via direct` with `1.1.1.1`/`1.0.0.1` answers.
- **Proxy.** This needs a working proxy that you are allowed to use. Copy `target/verify/current/config.toml`, add `[proxies.p]` with `url` and `outbound_ip`, set `proxy = "p"` on one upstream, and start the binary yourself on a new port. The log line shows `via p`. The base launch has no proxy, so report this journey as skipped with that precondition unless the user provides one.

## Gotchas

- **Known bug (as of 2026-12-02):** `DOT=1 $V launch` fails at startup. The process panics with `Could not automatically determine the process-level CryptoProvider from Rustls crate features`, and launch exits with `resolute exited during startup`. Cause: `reqwest` enables the rustls `ring` feature, while `rustls`/`tokio-rustls` default to `aws-lc-rs`. With both enabled, `rustls::ClientConfig::builder()` in `src/upstream/dot.rs` cannot pick one. Any user config with a DoT upstream crashes the same way. Report `upstream-dot-direct` as failed until it is fixed.
- The repo's own `config.toml` (gitignored) points at the user's LAN proxies. Never launch it for verification.
- An upstream that cannot be reached produces no DNS reply at all. See Gotchas in `serving.md`.
