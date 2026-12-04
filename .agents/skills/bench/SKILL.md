---
name: bench
description: Benchmark Resolute's release build with dnsperf against a local fake DoH upstream, and compare two results. Use to measure a performance change before and after, or to find the throughput ceiling. No query leaves the machine.
---

# Benchmark Resolute

The helper is `.agents/skills/bench/scripts/bench.sh` (`B` below). It needs `dnsperf` and the GeoIP file the `verify` skill uses (`RESOLUTE_BENCH_MMDB` overrides the path). It builds the release binary and `examples/fake_doh.rs`, the local upstream, then runs each scenario on a fresh Resolute process.

```bash
B=.agents/skills/bench/scripts/bench.sh
$B run                      # all scenarios, 3 runs of 10s each
$B run hit miss             # some scenarios
$B compare <dir A> <dir B>  # medians side by side, with the change in percent
```

Every query goes to `*.bench.test`, which matches no rule: routing scans a fake 20,000-entry domain list with keywords and regexps (a large geosite category) and falls to the default, the fake upstream. It answers A queries with two public addresses, so GeoIP lookups run as in production.

## Scenarios and their numbers

| Scenario | Load | Read |
|---|---|---|
| `hit` | 1,000 cached names, 2 in flight | `cpu_us_per_query`, latency |
| `hit-max` | cached names, 500 in flight | `qps` |
| `miss` | a new name every query, 2 in flight | `cpu_us_per_query`, latency |
| `tcp` | cached names over TCP, 500 in flight | `qps` |

`cpu_us_per_query` is Resolute's CPU time divided by the queries answered: the efficiency number, and the one most optimizations move. `hit` and `miss` keep two queries in flight, so the process runs steadily without saturating; both repeat within about 1%. A fixed query rate instead leaves workers idle between packets, and the number then jumps between two modes as macOS moves the process between efficiency and performance cores. `miss` also needs the low concurrency because the fake upstream speaks plain HTTP/1.1, where every extra concurrent request opens a new connection; a real HTTPS upstream multiplexes them over one HTTP/2 connection.

The `hit-max` ceiling (about 100,000 qps on an M4) is not dnsperf's or the receive loop's: more dnsperf threads or more receive tasks do not raise it. A profile (`sample <pid>`) shows the workers contending in the kernel's `sendto` on the one UDP socket; that contention also inflates `hit-max`'s `cpu_us_per_query`, so read only its `qps`. `tcp` has no such ceiling. Read `hit-max` as a regression check, not a target.

## Measuring a change

1. Run `$B run` on the base commit and on the change, with nothing else heavy running on the machine.
2. `$B compare` the two result dirs.
3. Every scenario repeats within about 1% on an idle machine. Check that the runs of each side in `summary.tsv` agree before trusting a median, and rerun with `REPEAT=5` when they spread.
4. Report the numbers with the result dir, and the scenario that shows the gain. A fix with no scenario that exercises it (DoT, for one: the fake upstream is DoH only) is measured some other way, and said so.

Results are in `target/bench/<timestamp>-<commit>/`; `-dirty` in the name means uncommitted changes were built.
