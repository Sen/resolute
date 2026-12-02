# AGENTS.md

Resolute is a DNS proxy written in Rust. It listens on UDP and TCP (IPv4 and IPv6), picks an upstream for each query by domain and GeoIP rules, and forwards the query over DoH or DoT, optionally through a SOCKS5 or HTTP proxy. See `README.md` for the config format and the architecture diagram.

## Layout

- `src/main.rs`: CLI (clap), config loading, startup.
- `src/server.rs`: UDP and TCP listeners, one per listen address.
- `src/router.rs`: rule matching and upstream selection, plus the per-query log line.
- `src/upstream/`: `mod.rs` holds the upstream trait; `doh.rs` (reqwest) and `dot.rs` (tokio-rustls) implement it.
- `src/cache.rs` (moka), `src/edns.rs` (EDNS Client Subnet), `src/geoip.rs` (maxminddb), `src/domain_list.rs` (v2fly `dlc.dat`), `src/config.rs` (TOML schema).

Unit tests live in `#[cfg(test)] mod tests` blocks inside these files. There is no `tests/` directory.

## Commands

```bash
cargo build
cargo test                                    # offline unit tests
cargo test -- --ignored                       # needs network access and a real mmdb file
cargo clippy --all-targets
rustfmt --edition 2024 <files you changed>
```

## Definition of done

1. `cargo build` and `cargo test` pass.
2. `cargo clippy --all-targets` shows no warning in code you added or changed.
3. Files you changed are formatted with `rustfmt`.
4. Behavior changes are proven end to end with the `verify` skill (see below), not only by unit tests.

The baseline is not clean yet: `cargo fmt --check` fails across most files, and clippy reports existing warnings. Do not reformat untouched files or fix existing warnings as part of unrelated work, because that buries the real change in noise. Do that only as its own change when asked.

## Verifying behavior

Use the project skill at `.agents/skills/verify/` (`.claude/skills/verify` is a symlink to it; edit only the `.agents` copy). It launches an isolated instance on a free port from 15353 up with its own generated config, drives it with `dig`, and reads the routing log line each query produced. Per-feature checks are in `.agents/skills/verify/features/`.

- Never drive or kill the user's own Resolute instance (for example one started with the repo's `config.toml`, often on port 53).
- Stop your instance with the skill's `stop` command when finished, including after failed attempts.

## Rules

- Never commit, overwrite, or print `config.toml`. It is the user's local config (gitignored) and holds real proxy addresses. Use `config.example.toml` for examples, and update it together with `README.md` when the config schema changes.
- Ask before adding a dependency, upgrading a major version, or changing the edition.
- Do not add `unsafe`.
- Do not download GeoIP or geosite data in tests. Network tests must be `#[ignore]` with a comment that says what they need.
- The server must keep running when one query or one upstream fails: log the error and drop that query (see `handle_udp_query` in `src/server.rs`). Never `unwrap` or `panic` on network input. Log noisy per-packet errors (such as the Windows UDP connection reset, error 10054) at `debug`, not `warn`.
- Release builds run on Windows (`.github/workflows/release.yml`), so keep code portable across Linux, macOS, and Windows.
