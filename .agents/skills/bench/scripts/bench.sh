#!/usr/bin/env bash
# Benchmark a release build of Resolute against a local fake DoH upstream with dnsperf.
# No query leaves the machine.
#
#   bench.sh run [SCENARIO...]   scenarios (default: all four):
#                                  hit      cached names, two in flight: CPU per query, latency
#                                  hit-max  cached names, as fast as the server answers: QPS ceiling
#                                  miss     a new name each query, two in flight: CPU per query, latency
#                                  tcp      cached names over TCP, as fast as the server answers
#                                REPEAT=N runs each scenario N times, each on a fresh process (default 3);
#                                DURATION=S seconds per run (default 10);
#                                LOG_LEVEL=L sets [server] log_level (default info, as in a default config)
#   bench.sh compare DIR_A DIR_B print the median of each metric in two result dirs side by side
#
# Results go to target/bench/<timestamp>-<commit>/: summary.tsv (one row per run) plus each
# run's dnsperf output and the tail of its server log.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
TARGET="${CARGO_TARGET_DIR:-$REPO/target}"
BENCH_ROOT="$TARGET/bench"
DATA="$BENCH_ROOT/data"
BIN="$TARGET/release/resolute"
FAKE="$TARGET/release/examples/fake_doh"
REPEAT="${REPEAT:-3}"
DURATION="${DURATION:-10}"
LOG_LEVEL="${LOG_LEVEL:-info}"

die() { echo "bench: $*" >&2; exit 1; }

default_mmdb() {
  if [[ "$(uname)" == "Darwin" ]]; then
    echo "$HOME/Library/Caches/resolute/Country.mmdb"
  else
    echo "${XDG_CACHE_HOME:-$HOME/.cache}/resolute/Country.mmdb"
  fi
}

port_busy() { lsof -nP -iUDP:"$1" -iTCP:"$1" >/dev/null 2>&1; }

free_port() {
  local port="$1"
  while port_busy "$port"; do port=$((port + 1)); done
  echo "$port"
}

# CPU seconds a process has used, from ps's [[dd-]hh:]mm:ss.cc
cpu_seconds() {
  ps -o time= -p "$1" | awk '{
    n = split($1, a, /[-:]/); s = 0
    for (i = 1; i <= n; i++) s = s * (i == n - 2 && n == 4 ? 24 : 60) + a[i]
    print s
  }'
}

rss_mb() { ps -o rss= -p "$1" | awk '{ printf "%.1f", $1 / 1024 }'; }

# Kill a pid we started, only if it still runs the command we started it with.
stop_pid() {
  local pid="$1" match="$2"
  if kill -0 "$pid" 2>/dev/null && ps -p "$pid" -o command= | grep -qF -- "$match"; then
    kill "$pid"
    for _ in $(seq 1 20); do kill -0 "$pid" 2>/dev/null || return 0; sleep 0.25; done
  fi
}

# The resolute this run started and its run dir, so the exit trap can stop it when a run
# ends early (dnsperf failing under set -e, Ctrl-C, or die); empty while none runs.
RESOLUTE_PID=""
RESOLUTE_DIR=""

stop_resolute() {
  [[ -n "$RESOLUTE_PID" ]] || return 0
  stop_pid "$RESOLUTE_PID" "-c $RESOLUTE_DIR/config.toml"
  RESOLUTE_PID=""
}

# Fake data, made once: query files and a domain list the size of a large geosite category.
make_data() {
  mkdir -p "$DATA"
  [[ -f "$DATA/hit.txt" ]] || awk 'BEGIN { for (i = 0; i < 1000; i++) print "h" i ".bench.test A" }' > "$DATA/hit.txt"
  [[ -f "$DATA/miss.txt" ]] || awk 'BEGIN { for (i = 0; i < 2000000; i++) print "m" i ".bench.test A" }' > "$DATA/miss.txt"
  [[ -f "$DATA/domains.txt" ]] || awk 'BEGIN {
    for (i = 0; i < 20000; i++) print "domain:s" i ".fake-list.test"
    for (i = 0; i < 30; i++) print "keyword:kw" i "-fake"
    for (i = 0; i < 10; i++) print "regexp:^re" i "[0-9]+\\.fake-re\\.test$"
  }' > "$DATA/domains.txt"
}

write_config() {
  local dir="$1" port="$2" fake_port="$3" mmdb="$4"
  cat > "$dir/config.toml" <<EOF
[server]
listen = ["127.0.0.1:$port"]
log_level = "$LOG_LEVEL"

[geoip]
path = "$mmdb"

[upstreams.fake]
type = "doh"
url = "http://127.0.0.1:$fake_port/dns-query"

[[rules]]
domain_list_file = ["$DATA/domains.txt"]
upstream = "fake"

[default]
upstream = "fake"
EOF
}

# Start resolute on the run's config; wait until a query answers through the fake upstream.
start_resolute() {
  local dir="$1" port="$2"
  "$BIN" -c "$dir/config.toml" > "$dir/server.log" 2>&1 &
  RESOLUTE_PID=$!
  RESOLUTE_DIR="$dir"
  for _ in $(seq 1 60); do
    kill -0 "$RESOLUTE_PID" 2>/dev/null || { tail -20 "$dir/server.log" >&2; die "resolute exited during startup"; }
    if dig @127.0.0.1 -p "$port" +time=1 +tries=1 "ready-$RANDOM.bench.test" A 2>/dev/null | grep -q "status: NOERROR"; then
      return 0
    fi
    sleep 0.25
  done
  die "resolute not ready after 15s; see $dir/server.log"
}

dnsperf_field() { awk -v key="$1" -F: '$1 ~ key { split($2, v, " "); print v[1]; exit }' "$2"; }

# Die unless dnsperf output file $2 completed queries and every response was NOERROR.
# The fake upstream answers every query NOERROR, so any other code (a SERVFAIL from a
# failed upstream) means the run did not do the work it claims to. $1 names the run.
check_all_noerror() {
  local what="$1" file="$2" completed noerror
  completed="$(dnsperf_field 'Queries completed' "$file")"
  [[ -n "$completed" && "$completed" -gt 0 ]] || die "$what completed no queries; see $file"
  noerror="$(awk '/Response codes:/ { for (i = 1; i < NF; i++) if ($i == "NOERROR") { print $(i + 1); exit } }' "$file")"
  [[ "${noerror:-0}" -eq "$completed" ]] || die "$what: only ${noerror:-0} of $completed responses were NOERROR; see $file"
}

# One run of one scenario on a fresh process; appends a row to summary.tsv.
run_once() {
  local out="$1" scenario="$2" round="$3" fake_port="$4" mmdb="$5"
  local dir="$out/$scenario-$round" port pid cpu_before cpu_after
  mkdir -p "$dir"
  port="$(free_port 15453)"
  write_config "$dir" "$port" "$fake_port" "$mmdb"
  start_resolute "$dir" "$port"
  pid="$RESOLUTE_PID"

  local args=(-s 127.0.0.1 -p "$port" -l "$DURATION")
  case "$scenario" in
    hit|hit-max|tcp)
      # Warm the cache with every name, then query them over and over. A name not sent
      # (the -l limit), lost, or not answered NOERROR is not cached, and the run would
      # measure misses.
      dnsperf "${args[@]}" -d "$DATA/hit.txt" -n 1 -q 100 > "$dir/warmup.txt" 2>&1
      check_all_noerror "$scenario run $round warm-up" "$dir/warmup.txt"
      local names=$(( $(wc -l < "$DATA/hit.txt") ))
      [[ "$(dnsperf_field 'Queries completed' "$dir/warmup.txt")" -eq "$names" ]] \
        || die "$scenario run $round warm-up did not answer all $names names; see $dir/warmup.txt"
      args+=(-d "$DATA/hit.txt")
      case "$scenario" in
        hit) args+=(-c 1 -q 2) ;;
        hit-max) args+=(-c 8 -T 4 -q 500) ;;
        tcp) args+=(-m tcp -c 8 -T 4 -q 500) ;;
      esac
      ;;
    miss)
      # Every name is new. Two queries in flight: plain-HTTP DoH opens a connection per
      # extra concurrent request, which a real HTTPS upstream multiplexes over one.
      args+=(-d "$DATA/miss.txt" -n 1 -c 1 -q 2)
      ;;
  esac

  cpu_before="$(cpu_seconds "$pid")"
  dnsperf "${args[@]}" > "$dir/dnsperf.txt" 2>&1
  cpu_after="$(cpu_seconds "$pid")"
  local rss; rss="$(rss_mb "$pid")"
  stop_resolute
  tail -50 "$dir/server.log" > "$dir/server-tail.log"
  rm -f "$dir/server.log"

  local completed qps latency lost runtime
  completed="$(dnsperf_field 'Queries completed' "$dir/dnsperf.txt")"
  lost="$(dnsperf_field 'Queries lost' "$dir/dnsperf.txt")"
  qps="$(dnsperf_field 'Queries per second' "$dir/dnsperf.txt")"
  latency="$(dnsperf_field 'Average Latency' "$dir/dnsperf.txt")"
  runtime="$(dnsperf_field 'Run time' "$dir/dnsperf.txt")"
  check_all_noerror "$scenario run $round" "$dir/dnsperf.txt"
  awk -v s="$scenario" -v r="$round" -v q="$qps" -v l="$latency" -v c="$completed" -v lo="$lost" \
      -v cpu="$(awk -v a="$cpu_before" -v b="$cpu_after" 'BEGIN { print b - a }')" -v t="$runtime" -v m="$rss" \
    'BEGIN { printf "%s\t%s\t%.0f\t%.3f\t%d\t%d\t%.2f\t%.0f\t%s\n", s, r, q, l * 1000, c, lo, cpu * 1e6 / c, cpu * 100 / t, m }' \
    >> "$out/summary.tsv"
}

cmd_run() {
  local scenarios=("$@")
  [[ ${#scenarios[@]} -gt 0 ]] || scenarios=(hit hit-max miss tcp)
  command -v dnsperf >/dev/null || die "dnsperf not found; install it (brew install dnsperf)"
  local mmdb="${RESOLUTE_BENCH_MMDB:-$(default_mmdb)}"
  [[ -f "$mmdb" ]] || die "GeoIP database not found at $mmdb. Set RESOLUTE_BENCH_MMDB to a Country.mmdb file."

  (cd "$REPO" && cargo build -q --release && cargo build -q --release --example fake_doh)
  make_data

  local commit; commit="$(git -C "$REPO" rev-parse --short HEAD)"
  [[ -z "$(git -C "$REPO" status --porcelain --untracked-files=no)" ]] || commit+="-dirty"
  local out; out="$BENCH_ROOT/$(date +%Y%m%d-%H%M%S)-$commit"
  mkdir -p "$out"
  printf 'scenario\trun\tqps\tavg_latency_ms\tcompleted\tlost\tcpu_us_per_query\tcpu_percent\trss_mb\n' > "$out/summary.tsv"

  local fake_port; fake_port="$(free_port 15480)"
  "$FAKE" "$fake_port" > "$out/fake_doh.log" 2>&1 &
  local fake_pid=$!
  trap 'stop_resolute; stop_pid '"$fake_pid"' fake_doh' EXIT
  for _ in $(seq 1 20); do grep -q listening "$out/fake_doh.log" 2>/dev/null && break; sleep 0.25; done

  local scenario round
  for scenario in "${scenarios[@]}"; do
    case "$scenario" in hit|hit-max|miss|tcp) ;; *) die "unknown scenario '$scenario' (hit, hit-max, miss, tcp)" ;; esac
    for round in $(seq 1 "$REPEAT"); do
      echo "bench: $scenario run $round/$REPEAT (${DURATION}s)" >&2
      run_once "$out" "$scenario" "$round" "$fake_port" "$mmdb"
    done
  done

  {
    echo "commit $commit, ${DURATION}s x $REPEAT, $(sysctl -n machdep.cpu.brand_string 2>/dev/null || uname -m), $(getconf _NPROCESSORS_ONLN) CPUs, log_level $LOG_LEVEL"
    column -t -s $'\t' "$out/summary.tsv"
    echo
    echo "median per scenario:"
    medians "$out/summary.tsv" | column -t -s $'\t'
  } | tee "$out/report.txt"
  echo "results: $out"
}

# Median of each metric per scenario.
medians() {
  awk -F'\t' 'NR > 1 { key = $1; n[key]++; for (i = 3; i <= 9; i++) v[key, i, n[key]] = $i; order[key] = 1 }
    END {
      print "scenario\tqps\tavg_latency_ms\tcompleted\tlost\tcpu_us_per_query\tcpu_percent\trss_mb"
      for (key in order) {
        line = key
        for (i = 3; i <= 9; i++) {
          m = n[key]
          for (a = 1; a <= m; a++) x[a] = v[key, i, a]
          for (a = 1; a <= m; a++) for (b = a + 1; b <= m; b++) if (x[b] + 0 < x[a] + 0) { t = x[a]; x[a] = x[b]; x[b] = t }
          line = line "\t" (m % 2 ? x[(m + 1) / 2] : (x[m / 2] + x[m / 2 + 1]) / 2)
        }
        print line
      }
    }' "$1"
}

cmd_compare() {
  [[ $# -eq 2 ]] || die "usage: bench.sh compare DIR_A DIR_B"
  local a="$1/summary.tsv" b="$2/summary.tsv"
  [[ -f "$a" && -f "$b" ]] || die "no summary.tsv in both dirs"
  echo "A: $1"
  echo "B: $2"
  join -t $'\t' <(medians "$a" | tail -n +2 | sort) <(medians "$b" | tail -n +2 | sort) | awk -F'\t' '
    BEGIN {
      split("qps avg_latency_ms cpu_us_per_query cpu_percent rss_mb", names, " ")
      split("2 3 6 7 8", cols, " ")
      print "scenario\tmetric\tA\tB\tchange"
    }
    {
      for (k = 1; k <= 5; k++) {
        i = cols[k] + 0; x = $i; y = $(i + 7)
        printf "%s\t%s\t%s\t%s\t%s\n", $1, names[k], x, y, (x + 0 ? sprintf("%+.1f%%", (y - x) * 100 / x) : "-")
      }
    }' | column -t -s $'\t'
}

case "${1:-}" in
  run) shift; cmd_run "$@" ;;
  compare) shift; cmd_compare "$@" ;;
  *) sed -n '2,16p' "$0"; exit 2 ;;
esac
