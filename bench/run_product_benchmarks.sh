#!/bin/sh
set -eu

REPO_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$REPO_ROOT"

BIN_DIR="${BIN_DIR:-$REPO_ROOT/bin}"
GW_BIN="$BIN_DIR/isurus-gateway"
KV_BIN="$BIN_DIR/isurus-kv"
LOADGEN_BIN="$REPO_ROOT/bench/tcp_loadgen"

GW_PORT="${GW_PORT:-18901}"
KV_PORT="${KV_PORT:-18902}"

CC="${CC:-cc}"
CFLAGS="-std=c99 -O2 -Wall -Wextra -Werror -pthread"

GW_PID=""
KV_PID=""

cleanup() {
    for pid in "$GW_PID" "$KV_PID"; do
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            kill -TERM "$pid" 2>/dev/null || true
            i=0
            while [ "$i" -lt 20 ] && kill -0 "$pid" 2>/dev/null; do
                sleep 0.05
                i=$((i + 1))
            done
            if kill -0 "$pid" 2>/dev/null; then
                kill -KILL "$pid" 2>/dev/null || true
            fi
            wait "$pid" 2>/dev/null || true
        fi
    done
}
trap cleanup EXIT INT TERM

stop_daemon() {
    pid="$1"
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        kill -TERM "$pid" 2>/dev/null || true
        i=0
        while [ "$i" -lt 20 ] && kill -0 "$pid" 2>/dev/null; do
            sleep 0.05
            i=$((i + 1))
        done
        if kill -0 "$pid" 2>/dev/null; then
            kill -KILL "$pid" 2>/dev/null || true
        fi
        wait "$pid" 2>/dev/null || true
    fi
}

now_ms() {
    # POSIX-friendly monotonic/wall ms via python3 if available, else date +%s%3N
    if command -v date >/dev/null 2>&1; then
        t=$(date +%s%3N 2>/dev/null || true)
        case "$t" in
            *[!0-9]*|"") ;;
            *) echo "$t"; return 0 ;;
        esac
    fi
    python3 -c 'import time; print(int(time.monotonic()*1000))'
}

wait_port_ready() {
    port="$1"
    t0=$(now_ms)
    i=0
    while [ "$i" -lt 200 ]; do
        if python3 -c "import socket,sys; s=socket.socket(); s.settimeout(0.05); sys.exit(0 if s.connect_ex(('127.0.0.1',$port))==0 else 1)" 2>/dev/null; then
            t1=$(now_ms)
            echo $((t1 - t0))
            return 0
        fi
        sleep 0.005
        i=$((i + 1))
    done
    echo "TIMEOUT"
    return 1
}

read_peak_rss_kb() {
    pid="$1"
    if [ -r "/proc/$pid/status" ]; then
        val=$(awk '/^VmHWM:/ {print $2; found=1} END {if (!found) print ""}' "/proc/$pid/status")
        if [ -z "$val" ]; then
            val=$(awk '/^VmRSS:/ {print $2}' "/proc/$pid/status")
        fi
        echo "${val:-0}"
    else
        echo "N/A"
    fi
}

parse_kv() {
    line="$1"
    key="$2"
    echo "$line" | tr ' ' '\n' | awk -F= -v k="$key" '$1==k {print $2; exit}'
}

echo "==> Building isurus-gateway, isurus-kv, and bench/tcp_loadgen (-O2, strict C99, zero -lm)"
make -f Makefile.products BIN_DIR="$BIN_DIR" "$GW_BIN" "$KV_BIN" >/dev/null
"$CC" $CFLAGS "$REPO_ROOT/bench/tcp_loadgen.c" -o "$LOADGEN_BIN"

GW_SIZE=$(wc -c < "$GW_BIN" | tr -d ' ')
KV_SIZE=$(wc -c < "$KV_BIN" | tr -d ' ')
LG_SIZE=$(wc -c < "$LOADGEN_BIN" | tr -d ' ')

echo "==> Binary sizes (bytes, unstripped -O2): isurus-gateway=$GW_SIZE isurus-kv=$KV_SIZE tcp_loadgen=$LG_SIZE"
echo ""

# --- Benchmark isurus-gateway ---
"$GW_BIN" --port "$GW_PORT" >/tmp/isurus_gw_bench.log 2>&1 &
GW_PID=$!
GW_COLD_MS=$(wait_port_ready "$GW_PORT")
GW_RSS_IDLE=$(read_peak_rss_kb "$GW_PID")

GW_1T=$("$LOADGEN_BIN" --mode http --host 127.0.0.1 --port "$GW_PORT" --path /healthz --threads 1 --requests 2000)
GW_4T=$("$LOADGEN_BIN" --mode http --host 127.0.0.1 --port "$GW_PORT" --path /healthz --threads 4 --requests 4000)
GW_RSS_PEAK=$(read_peak_rss_kb "$GW_PID")
stop_daemon "$GW_PID"
GW_PID=""

# --- Benchmark isurus-kv ---
"$KV_BIN" --port "$KV_PORT" >/tmp/isurus_kv_bench.log 2>&1 &
KV_PID=$!
KV_COLD_MS=$(wait_port_ready "$KV_PORT")
KV_RSS_IDLE=$(read_peak_rss_kb "$KV_PID")

KV_PING=$("$LOADGEN_BIN" --mode resp3 --host 127.0.0.1 --port "$KV_PORT" --cmd ping --threads 1 --requests 10000)
KV_SET=$("$LOADGEN_BIN" --mode resp3 --host 127.0.0.1 --port "$KV_PORT" --cmd set --threads 1 --requests 5000)
KV_GET=$("$LOADGEN_BIN" --mode resp3 --host 127.0.0.1 --port "$KV_PORT" --cmd get --threads 1 --requests 5000)
KV_MIX=$("$LOADGEN_BIN" --mode resp3 --host 127.0.0.1 --port "$KV_PORT" --cmd mix --threads 4 --requests 4000)
KV_RSS_PEAK=$(read_peak_rss_kb "$KV_PID")
stop_daemon "$KV_PID"
KV_PID=""

rm -f /tmp/isurus_gw_bench.log /tmp/isurus_kv_bench.log

echo "## Live TCP Benchmark Results"
echo ""
echo "| Service | Workload | Threads | Requests | Errors | Cold Start (ms) | Idle/Peak RSS (KB) | Elapsed (ms) | Throughput (req/s) | p50 (µs) | p95 (µs) | p99 (µs) | max (µs) |"
echo "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"

emit_row() {
    svc="$1"
    wl="$2"
    cold="$3"
    rss_i="$4"
    rss_p="$5"
    line="$6"
    t=$(parse_kv "$line" threads)
    ok=$(parse_kv "$line" ok)
    err=$(parse_kv "$line" errors)
    el=$(parse_kv "$line" elapsed_ms)
    rps=$(parse_kv "$line" rps)
    p50=$(parse_kv "$line" p50_us)
    p95=$(parse_kv "$line" p95_us)
    p99=$(parse_kv "$line" p99_us)
    mx=$(parse_kv "$line" max_us)
    printf "| %s | %s | %s | %s | %s | %s | %s / %s | %s | %s | %s | %s | %s | %s |\n" \
        "$svc" "$wl" "$t" "$ok" "$err" "$cold" "$rss_i" "$rss_p" "$el" "$rps" "$p50" "$p95" "$p99" "$mx"
}

emit_row "isurus-gateway" "HTTP/1.1 GET /healthz" "$GW_COLD_MS" "$GW_RSS_IDLE" "$GW_RSS_PEAK" "$GW_1T"
emit_row "isurus-gateway" "HTTP/1.1 GET /healthz" "$GW_COLD_MS" "$GW_RSS_IDLE" "$GW_RSS_PEAK" "$GW_4T"
emit_row "isurus-kv" "RESP3 PING" "$KV_COLD_MS" "$KV_RSS_IDLE" "$KV_RSS_PEAK" "$KV_PING"
emit_row "isurus-kv" "RESP3 SET" "$KV_COLD_MS" "$KV_RSS_IDLE" "$KV_RSS_PEAK" "$KV_SET"
emit_row "isurus-kv" "RESP3 GET" "$KV_COLD_MS" "$KV_RSS_IDLE" "$KV_RSS_PEAK" "$KV_GET"
emit_row "isurus-kv" "RESP3 MIX (PING/SET/GET)" "$KV_COLD_MS" "$KV_RSS_IDLE" "$KV_RSS_PEAK" "$KV_MIX"

echo ""
echo "### Raw tcp_loadgen Output"
echo "$GW_1T"
echo "$GW_4T"
echo "$KV_PING"
echo "$KV_SET"
echo "$KV_GET"
echo "$KV_MIX"
