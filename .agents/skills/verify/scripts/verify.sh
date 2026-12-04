#!/usr/bin/env bash
# Drive a private Resolute instance for verification.
#
#   verify.sh launch          build, write an isolated config, start, wait until a real query answers
#                             (DOT=1 adds a DoT upstream as rule #5; PORT=N picks the first port to try;
#                              ECS_LOCAL=1 switches the google upstream to edns_client_ip = "local";
#                              LOCAL_IP=IP sets [default] local_ip;
#                              WEB=1 adds a [web] section on the first free port from 18053, with the
#                              query log in the run dir; WEB_USER/WEB_PASS turn on Basic Auth;
#                              BROKEN=1 adds a last rule sending broken.test to an upstream that refuses connections;
#                              GEOCHECK=1 adds [default.geoip_check]: country CN, upstream cloudflare;
#                              STALL=1 adds a last rule sending stalled.test to a DoT upstream that accepts
#                              connections and never replies;
#                              RATELIMIT=1 gives cloudflare and google max_qps = 2 and rule #4 the order [cloudflare, google];
#                              OPTIMISTIC=1 turns on the optimistic cache with short times: every entry is fresh
#                              for 5s (max_ttl = negative_ttl = 5), stale answers carry TTL 7, max age 10s;
#                              NOCACHE=1 sets [cache] enabled = false;
#                              GEOIP_UPDATE=SECS downloads GeoIP from a local HTTP server instead: the cache
#                              starts with an empty database that is due for its hourly update in SECS seconds,
#                              and the server offers the real one (GEOIP_BROKEN=1 offers a non-database file))
#   verify.sh doctor          read-only health check of the current run
#   verify.sh q NAME ARGS...  run `dig @127.0.0.1 -p PORT ARGS...`, save transcript + new log lines as evidence
#   verify.sh web PATH [CURL ARGS...]  GET http://127.0.0.1:WEB_PORT/PATH, save headers + body as evidence
#   verify.sh sql 'SQL'       run read-only SQL against the run's query log, save the result as evidence
#   verify.sh log             print the current run's server log
#   verify.sh stop            kill the instance this script started; keep the evidence
#
# Runs live in target/verify/run-<timestamp>/ ; target/verify/current points at the latest one.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
VERIFY_ROOT="$REPO/target/verify"
CURRENT="$VERIFY_ROOT/current"
BIN="${CARGO_TARGET_DIR:-$REPO/target}/debug/resolute"

die() { echo "verify: $*" >&2; exit 1; }

default_mmdb() {
  if [[ "$(uname)" == "Darwin" ]]; then
    echo "$HOME/Library/Caches/resolute/Country.mmdb"
  else
    echo "${XDG_CACHE_HOME:-$HOME/.cache}/resolute/Country.mmdb"
  fi
}

# Unique name each call: a real upstream round-trip that never touches the cache.
# Upstreams answer NXDOMAIN for .invalid, so either status proves resolution works.
probe() {
  dig @127.0.0.1 -p "$1" +time=3 +tries=1 "probe-$RANDOM$RANDOM.invalid" A | grep -qE "status: (NXDOMAIN|NOERROR)"
}

strip_ansi() { sed $'s/\x1b\\[[0-9;]*m//g'; }

port_busy() { lsof -nP -iUDP:"$1" -iTCP:"$1" >/dev/null 2>&1; }

run_dir() {
  local dir="${RUN:-$CURRENT}"
  [[ -e "$dir" ]] || die "no run at $dir; run 'verify.sh launch' first"
  (cd "$dir" && pwd -P)
}

# A MaxMind database with no networks (so every address logs as `??`), last written
# 3600 - $2 seconds ago: an hourly update falls due $2 seconds from now.
write_empty_mmdb() {
  python3 - "$1" "$2" <<'PY'
import os, sys, time

def string(s):
    return bytes([0x40 | len(s)]) + s.encode()

def uint16(key, v):
    return string(key) + bytes([0xA2]) + v.to_bytes(2, "big")

db = bytes([0, 0, 1, 0, 0, 1]) + bytes(16) + b"\xab\xcd\xefMaxMind.com" + bytes([0xE9])
db += string("node_count") + bytes([0xC4, 0, 0, 0, 1])
db += uint16("record_size", 24) + uint16("ip_version", 4)
db += string("database_type") + string("Test")
db += string("languages") + bytes([0x00, 0x04])
db += uint16("binary_format_major_version", 2) + uint16("binary_format_minor_version", 0)
db += string("build_epoch") + bytes([0x08, 0x02]) + bytes(8)
db += string("description") + bytes([0xE1]) + string("en") + string("Test")
with open(sys.argv[1], "wb") as f:
    f.write(db)
written = time.time() - (3600 - int(sys.argv[2]))
os.utime(sys.argv[1], (written, written))
PY
}

pid_alive() { [[ -f "$1/pid" ]] && kill -0 "$(cat "$1/pid")" 2>/dev/null; }

cmd_launch() {
  local mmdb="${RESOLUTE_VERIFY_MMDB:-$(default_mmdb)}"
  [[ -f "$mmdb" ]] || die "GeoIP database not found at $mmdb. Set RESOLUTE_VERIFY_MMDB to a Country.mmdb file, or run resolute once with a geoip.url config to populate the cache."

  local port="${PORT:-15353}"
  local google_ecs="120.76.0.0/14"
  [[ "${ECS_LOCAL:-0}" == 1 ]] && google_ecs="local"
  local cloudflare_limit="" google_limit="" rule4_upstream='"cloudflare"'
  if [[ "${RATELIMIT:-0}" == 1 ]]; then
    cloudflare_limit="max_qps = 2"
    google_limit="max_qps = 2"
    rule4_upstream='["cloudflare", "google"]'
  fi
  local cache_enabled=true cache_extra=""
  [[ "${NOCACHE:-0}" == 1 ]] && cache_enabled=false
  if [[ "${OPTIMISTIC:-0}" == 1 ]]; then
    cache_extra=$'min_ttl = 1\nmax_ttl = 5\nnegative_ttl = 5\noptimistic = true\noptimistic_answer_ttl = 7\noptimistic_max_age = 10'
  fi
  local local_ip_line=""
  [[ -n "${LOCAL_IP:-}" ]] && local_ip_line="local_ip = \"$LOCAL_IP\""
  while port_busy "$port"; do port=$((port + 1)); done
  local geoip_port=""
  if [[ -n "${GEOIP_UPDATE:-}" ]]; then
    [[ "$GEOIP_UPDATE" =~ ^[0-9]+$ && "$GEOIP_UPDATE" -le 3600 ]] || die "GEOIP_UPDATE must be 0..3600 seconds"
    geoip_port=$((port + 2000))
    while port_busy "$geoip_port"; do geoip_port=$((geoip_port + 1)); done
  fi
  local web_port="" web_section=""
  if [[ "${WEB:-0}" == 1 ]]; then
    web_port=18053
    while port_busy "$web_port"; do web_port=$((web_port + 1)); done
  fi

  (cd "$REPO" && cargo build -q)

  local dir="$VERIFY_ROOT/run-$(date +%Y%m%d-%H%M%S)"
  mkdir -p "$dir/evidence"
  dir="$(cd "$dir" && pwd -P)"
  echo "$port" > "$dir/port"
  if [[ -n "$web_port" ]]; then
    echo "$web_port" > "$dir/web_port"
    web_section="[web]
listen = \"127.0.0.1:$web_port\"
db_path = \"$dir/query-log.sqlite\""
    if [[ -n "${WEB_USER:-}" ]]; then
      web_section+="
username = \"$WEB_USER\"
password = \"${WEB_PASS:-}\""
    fi
  fi

  local geoip_section="path = \"$mmdb\""
  if [[ -n "$geoip_port" ]]; then
    mkdir -p "$dir/geoip-served" "$dir/geoip-cache"
    if [[ "${GEOIP_BROKEN:-0}" == 1 ]]; then
      echo "<html>not a database</html>" > "$dir/geoip-served/Country.mmdb"
    else
      cp "$mmdb" "$dir/geoip-served/Country.mmdb"
    fi
    write_empty_mmdb "$dir/geoip-cache/Country.mmdb" "$GEOIP_UPDATE"
    cp "$dir/geoip-cache/Country.mmdb" "$dir/geoip-cache-initial.mmdb"
    # The run dir in --directory marks the process as this run's for stop.
    python3 -m http.server --bind 127.0.0.1 --directory "$dir/geoip-served" "$geoip_port" \
      > "$dir/evidence/geoip-http.log" 2>&1 &
    echo $! > "$dir/geoip_pid"
    geoip_section="url = \"http://127.0.0.1:$geoip_port/Country.mmdb\"
cache_dir = \"$dir/geoip-cache\"
update_interval_hours = 1"
  fi

  cat > "$dir/domains.txt" <<'EOF'
# v2fly text format, loaded through rule #4 (domain_list_file)
domain:example.org
full:www.example.net
EOF

  cat > "$dir/config.toml" <<EOF
# Generated by .agents/skills/verify/scripts/verify.sh -- verification only.
[server]
listen = ["127.0.0.1:$port", "[::1]:$port"]
log_level = "info"

[geoip]
$geoip_section

[cache]
enabled = $cache_enabled
$cache_extra

[upstreams.alidns]
type = "doh"
url = "https://223.5.5.5/dns-query"

[upstreams.cloudflare]
type = "doh"
url = "https://1.1.1.1/dns-query"
$cloudflare_limit

[upstreams.google]
type = "doh"
url = "https://8.8.8.8/dns-query"
edns_client_ip = "$google_ecs"
$google_limit

[[rules]]
domain = ["example.com"]
upstream = "cloudflare"

[[rules]]
domain_suffix = [".cn"]
upstream = "alidns"

[[rules]]
domain_keyword = ["myaddr"]
upstream = "google"

[[rules]]
domain_list_file = ["$dir/domains.txt"]
upstream = $rule4_upstream

[default]
upstream = "alidns"
$local_ip_line

$web_section
EOF

  if [[ "${DOT:-0}" == 1 ]]; then
    cat >> "$dir/config.toml" <<'EOF'

[upstreams.cloudflare_dot]
type = "dot"
server = "1.1.1.1:853"
hostname = "one.one.one.one"

[[rules]]
domain = ["one.one.one.one"]
upstream = "cloudflare_dot"
EOF
  fi

  if [[ "${BROKEN:-0}" == 1 ]]; then
    cat >> "$dir/config.toml" <<'EOF'

# Nothing listens on port 1, so every query routed here fails before reaching an upstream.
[upstreams.broken]
type = "doh"
url = "https://127.0.0.1:1/dns-query"

[[rules]]
domain = ["broken.test"]
upstream = "broken"

# Fails over from the unreachable upstream to cloudflare.
[[rules]]
domain = ["failover.test"]
upstream = ["broken", "cloudflare"]
EOF
  fi

  if [[ "${GEOCHECK:-0}" == 1 ]]; then
    cat >> "$dir/config.toml" <<'EOF'

# A default-route answer with no address in CN is asked again of cloudflare.
[default.geoip_check]
country = "CN"
upstream = "cloudflare"
EOF
  fi

  if [[ "${STALL:-0}" == 1 ]]; then
    local stall_port=$((port + 1000))
    while port_busy "$stall_port"; do stall_port=$((stall_port + 1)); done
    # A tarpit: accept every TCP connection and hold it open without sending a byte.
    # The run dir argument is unused; it marks the process as this run's for stop.
    python3 -c 'import socket, sys
s = socket.create_server(("127.0.0.1", int(sys.argv[1])))
held = []
while True:
    held.append(s.accept()[0])' "$stall_port" "$dir" > "$dir/evidence/stall.log" 2>&1 &
    echo $! > "$dir/stall_pid"
    cat >> "$dir/config.toml" <<EOF

# Accepts TCP and never answers, so every query routed here stalls until the upstream times out.
[upstreams.stalled]
type = "dot"
server = "127.0.0.1:$stall_port"
hostname = "stalled.test"

[[rules]]
domain = ["stalled.test"]
upstream = "stalled"

# Gives up on the tarpit after attempt_timeout_ms and fails over to cloudflare.
[[rules]]
domain = ["stalled-failover.test"]
upstream = ["stalled", "cloudflare"]
EOF
  fi

  "$BIN" -c "$dir/config.toml" > "$dir/evidence/server.log" 2>&1 &
  echo $! > "$dir/pid"
  ln -sfn "$dir" "$CURRENT"

  local i
  for i in $(seq 1 60); do
    pid_alive "$dir" || { cat "$dir/evidence/server.log" >&2; die "resolute exited during startup"; }
    if grep -q "TCP DNS server listening on 127.0.0.1:$port" "$dir/evidence/server.log" \
      && grep -q "UDP DNS server listening on 127.0.0.1:$port" "$dir/evidence/server.log" \
      && probe "$port"; then
      echo "READY run=$dir port=$port pid=$(cat "$dir/pid")${web_port:+ web=http://127.0.0.1:$web_port}"
      return 0
    fi
    sleep 0.5
  done
  die "not ready after 30s; see $dir/evidence/server.log"
}

cmd_doctor() {
  local dir port pid ok=1
  dir="$(run_dir)"; port="$(cat "$dir/port")"; pid="$(cat "$dir/pid" 2>/dev/null || echo none)"
  echo "run:  $dir"
  if pid_alive "$dir"; then echo "ok    process $pid alive"; else echo "FAIL  process $pid not running"; ok=0; fi
  if ps -p "$pid" -o command= 2>/dev/null | grep -qF -- "-c $dir/config.toml"; then
    echo "ok    pid $pid is resolute with this run's config"
  else echo "FAIL  pid $pid is not this run's resolute"; ok=0; fi
  if lsof -nP -a -p "$pid" -iUDP:"$port" >/dev/null 2>&1 && lsof -nP -a -p "$pid" -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1; then
    echo "ok    pid $pid owns UDP+TCP :$port"
  else echo "FAIL  pid $pid does not own UDP+TCP :$port"; ok=0; fi
  if [[ "$BIN" -nt "$dir/config.toml" ]]; then echo "WARN  binary rebuilt after launch; relaunch to test the new code"; fi
  if probe "$port"; then
    echo "ok    uncached probe query resolved through an upstream"
  else echo "FAIL  probe query did not answer NOERROR"; ok=0; fi
  [[ $ok == 1 ]] || exit 1
}

cmd_q() {
  [[ $# -ge 2 ]] || die "usage: verify.sh q NAME DIG_ARGS..."
  local name="$1"; shift
  local dir port before out
  dir="$(run_dir)"; port="$(cat "$dir/port")"
  pid_alive "$dir" || die "instance not running; run doctor"
  before="$(wc -l < "$dir/evidence/server.log")"
  out="$dir/evidence/$(date +%H%M%S)-$name.txt"
  {
    echo "\$ dig @127.0.0.1 -p $port $*"
    dig @127.0.0.1 -p "$port" "$@" || true
    sleep 0.3
    echo "--- server.log lines written by this query ---"
    tail -n +"$((before + 1))" "$dir/evidence/server.log" | strip_ansi
  } > "$out"
  cat "$out"
  echo "evidence: $out"
}

cmd_web() {
  [[ $# -ge 1 ]] || die "usage: verify.sh web PATH [CURL ARGS...]"
  local path="$1"; shift
  local dir url out
  dir="$(run_dir)"
  [[ -f "$dir/web_port" ]] || die "this run has no web page; launch with WEB=1"
  url="http://127.0.0.1:$(cat "$dir/web_port")$path"
  out="$dir/evidence/$(date +%H%M%S)-web$(printf '%s' "$path" | tr -c 'A-Za-z0-9' '-' | cut -c1-40).txt"
  {
    echo "\$ curl -i $url $*"
    curl -sS -i "$url" "$@" || true
  } > "$out"
  cat "$out"
  echo "evidence: $out"
}

cmd_sql() {
  [[ $# -eq 1 ]] || die "usage: verify.sh sql 'SELECT ...'"
  local dir out
  dir="$(run_dir)"
  [[ -f "$dir/query-log.sqlite" ]] || die "no query log in this run; launch with WEB=1"
  out="$dir/evidence/$(date +%H%M%S)-sql.txt"
  {
    echo "\$ sqlite3 -readonly query-log.sqlite \"$1\""
    sqlite3 -readonly -header -column "$dir/query-log.sqlite" "$1"
  } > "$out"
  cat "$out"
  echo "evidence: $out"
}

cmd_log() { strip_ansi < "$(run_dir)/evidence/server.log"; }

cmd_stop() {
  local dir pid port
  dir="$(run_dir)"; port="$(cat "$dir/port")"
  if [[ -f "$dir/pid" ]]; then
    pid="$(cat "$dir/pid")"
    if kill -0 "$pid" 2>/dev/null && ps -p "$pid" -o command= | grep -qF -- "-c $dir/config.toml"; then
      kill "$pid"
      for _ in $(seq 1 20); do kill -0 "$pid" 2>/dev/null || break; sleep 0.25; done
    fi
    rm -f "$dir/pid"
  fi
  if [[ -f "$dir/geoip_pid" ]]; then
    pid="$(cat "$dir/geoip_pid")"
    if kill -0 "$pid" 2>/dev/null && ps -p "$pid" -o command= | grep -qF -- "$dir"; then kill "$pid"; fi
    rm -f "$dir/geoip_pid"
  fi
  if [[ -f "$dir/stall_pid" ]]; then
    pid="$(cat "$dir/stall_pid")"
    if kill -0 "$pid" 2>/dev/null && ps -p "$pid" -o command= | grep -qF -- "$dir"; then kill "$pid"; fi
    rm -f "$dir/stall_pid"
  fi
  if [[ -e "$CURRENT" && "$(cd "$CURRENT" && pwd -P)" == "$dir" ]]; then rm -f "$CURRENT"; fi
  if port_busy "$port"; then echo "WARN  :$port still in use by another process"; fi
  echo "stopped; evidence kept in $dir"
}

case "${1:-}" in
  launch) shift; cmd_launch "$@" ;;
  doctor) shift; cmd_doctor "$@" ;;
  q) shift; cmd_q "$@" ;;
  web) shift; cmd_web "$@" ;;
  sql) shift; cmd_sql "$@" ;;
  log) shift; cmd_log "$@" ;;
  stop) shift; cmd_stop "$@" ;;
  *) sed -n '2,15p' "$0"; exit 2 ;;
esac
