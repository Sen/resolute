---
name: perf-review
description: Review Resolute's per-query hot path for performance costs that clippy cannot see, and report them ranked. Read-only.
disable-model-invocation: true
---

# Performance review

Find what each DNS query costs beyond what it must, on the path every query takes. Clippy (see `[lints.clippy]` in `Cargo.toml`) already catches local waste such as a clone whose source is never used again; this review finds what needs knowledge of the whole path: how often code runs, what a library does inside, and which work has no consumer.

This is a review. Leave the code unchanged and end with the report.

## Scope

- No argument: review the whole hot path.
- A git ref or range (such as `main` or `HEAD~3..`): review only hot functions the diff adds or changes, plus any function whose call count per query the diff changes.

## Steps

### 1. Map the hot path

Trace a query from `run_udp` and `run_tcp` in `src/server.rs` to the reply bytes written back, through every function it calls, including closures, `Drop` impls, and the work spawned for it (a stale-entry refresh, the query log writer). Follow every branch: cache hit, stale hit, miss, coalesced follower, rate limited, upstream failure, GeoIP check re-ask, DoH and DoT.

Tag each function by how often it runs:

- **hot**: once or more per query.
- **warm**: per connection, per web page request, or per background refresh.
- **cold**: at startup or config load.

Done when every function on every branch is in the map with its tag and how many times it runs for one query. Review only hot functions; note a warm one only if it holds a lock or blocks a thread that hot code needs.

### 2. Check every hot function

Apply every category below to every hot function. Done when each pair (function, category) is either a finding or cleared.

- **Deep copy**: a clone of a `Message`, `Vec`, `String`, or `Record`. Include copies a library makes for you: read the crate's source (its path is the `manifest_path` that `cargo metadata --format-version 1` gives; `CARGO_HOME` may not be `~/.cargo`) to learn what a call returns (for example whether a cache `get` clones the stored value), never assume it from the name.
- **Repeated work**: the same value derived more than once for one query, such as a name rendered to a string or a cache key built again in each function that needs it.
- **Work without a consumer**: a lookup, string, or `format!` whose only reader is a log line at a disabled level, or a query log that is not configured. `tracing` macros skip their arguments when the level is off; arguments computed into a variable before the macro do not.
- **Allocation**: `to_string`, `to_lowercase`, `format!`, `collect`, or a new `Vec` per query where a borrow, a value computed once at startup, or a reused buffer would do.
- **Scan**: per-query work that grows with the size of the config or a domain list, such as a linear pass over keywords or regexps.
- **Lock**: a lock taken per query, its hold time, whether every query contends on the same one, and whether a guard lives across an `.await`.
- **Round trip**: a message parsed into a struct and serialized back where the bytes could pass through or be patched in place.
- **I/O**: syscalls and TLS records per query, and how often a connection is opened instead of reused.

A **justified copy** is a cost the design needs: data a spawned task must own, a request copied because the route mutates it (ECS, DNS Cookie), a value a channel hands to another thread. Clear it, and name what forces it.

### 3. Rank and report

For each finding give:

- `file:line` and the function.
- The branches it is on and how many times it runs per query.
- What it costs: what is copied or allocated, and its size where known (a typical answer is a few hundred bytes; a `Message` holds several heap vectors).
- The fix, and what it must keep intact: the TTL, coalescing, and error-reply behavior that `cargo test` and the `verify` skill check, and the rules in `AGENTS.md` (no `unsafe`, no `panic` on network input, a dependency only after asking).
- Rank: cost per run times runs per query, times the share of queries on that branch. Cache hits are the common case for a warm cache.

Report the expected gain of every fix as an estimate, and name the `bench` scenario that would measure it (or say none does). A gain counts as real only once `bench` measures it.

End with a ranked table, then the cleared justified copies, one line each.
