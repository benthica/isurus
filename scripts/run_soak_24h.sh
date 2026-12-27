#!/usr/bin/env bash
# Configurable Production Soak Harness for Isurus (default 24h = 86400s; override via DURATION_SECS)
# Drives live bench/soak/soak_server.c over HTTP/1.1 and tracks live PID VmRSS, open FDs, errors, and p50/p95/p99 latency.
set -eu

DURATION_SECS="${DURATION_SECS:-86400}"
SAMPLE_INTERVAL="${SAMPLE_INTERVAL:-1}"
MAX_RSS_DRIFT_PCT="${MAX_RSS_DRIFT_PCT:-15}"
SOAK_PORT="${SOAK_PORT:-18089}"
CC_BIN="${CC:-cc}"

if [ "${1:-}" = "--smoke" ]; then
  DURATION_SECS=3
fi

TMPDIR_SOAK="$(mktemp -d /tmp/isurus_soak.XXXXXX)"
trap 'rm -rf "$TMPDIR_SOAK"' EXIT

"$CC_BIN" -std=c99 -D_GNU_SOURCE -O2 -Wall -Wextra -Werror -Iruntime \
  bench/soak/soak_server.c -pthread -o "$TMPDIR_SOAK/soak_server"

echo "=== Isurus Production Daemon Soak Harness ==="
echo "Duration: ${DURATION_SECS}s | Sample interval: ${SAMPLE_INTERVAL}s | Max RSS drift: ${MAX_RSS_DRIFT_PCT}% | Port: ${SOAK_PORT}"

python3 - "$TMPDIR_SOAK/soak_server" "$DURATION_SECS" "$MAX_RSS_DRIFT_PCT" "$SAMPLE_INTERVAL" "$SOAK_PORT" << 'PYEOF'
import http.client, os, signal, subprocess, sys, time

bin_path = sys.argv[1]
duration = float(sys.argv[2])
max_drift_pct = float(sys.argv[3])
sample_interval = float(sys.argv[4])
port = int(sys.argv[5])

def read_rss_kb(pid: int) -> float:
    status_path = f"/proc/{pid}/status"
    if os.path.exists(status_path):
        with open(status_path, "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return float(line.split()[1])
    out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], text=True).strip()
    return float(out) if out else 0.0

def read_fd_count(pid: int) -> int:
    fd_dir = f"/proc/{pid}/fd"
    if os.path.isdir(fd_dir):
        try:
            return len(os.listdir(fd_dir))
        except OSError:
            return -1
    return -1

proc = subprocess.Popen([bin_path, "--port", str(port)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
try:
    ready_line = proc.stdout.readline().strip()
    if not ready_line.startswith("READY"):
        err = proc.stderr.read()
        raise RuntimeError(f"soak_server failed to start: {ready_line!r} {err}")

    start = time.monotonic()
    last_sample = 0.0
    latencies_ms = []
    rss_samples = []
    fd_samples = []
    errors = 0

    while (time.monotonic() - start) < duration:
        t0 = time.perf_counter()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            conn.request("GET", "/health")
            resp = conn.getresponse()
            _ = resp.read()
            conn.close()
            if resp.status != 200:
                errors += 1
        except Exception:
            errors += 1
        dt_ms = (time.perf_counter() - t0) * 1000.0
        if len(latencies_ms) < 200000:
            latencies_ms.append(dt_ms)
        now = time.monotonic()
        if not rss_samples or (now - last_sample) >= sample_interval:
            rss_samples.append(read_rss_kb(proc.pid))
            fd_cnt = read_fd_count(proc.pid)
            if fd_cnt >= 0:
                fd_samples.append(fd_cnt)
            last_sample = now

    n = len(latencies_ms)
    if n == 0:
        print("FAIL: zero iterations completed during soak", file=sys.stderr)
        sys.exit(1)
    latencies_ms.sort()
    p50 = latencies_ms[int(n * 0.50)]
    p95 = latencies_ms[min(n - 1, int(n * 0.95))]
    p99 = latencies_ms[min(n - 1, int(n * 0.99))]

    first_rss = rss_samples[0] if rss_samples else 1.0
    last_rss = rss_samples[-1] if rss_samples else 1.0
    drift_pct = ((last_rss - first_rss) / max(first_rss, 1.0)) * 100.0

    print(f"Completed HTTP requests: {n} | Errors: {errors}")
    print(f"Latency (ms): p50={p50:.2f}  p95={p95:.2f}  p99={p99:.2f}")
    print(f"Live PID RSS (KB): start={first_rss:.0f}  end={last_rss:.0f}  drift={drift_pct:.2f}%")
    if fd_samples:
        print(f"Open FDs: start={fd_samples[0]}  end={fd_samples[-1]}  delta={fd_samples[-1] - fd_samples[0]}")

    if errors > 0:
        print("FAIL: non-zero error count during soak", file=sys.stderr)
        sys.exit(1)
    if drift_pct > max_drift_pct:
        print(f"FAIL: RSS drift {drift_pct:.2f}% exceeded limit {max_drift_pct}%", file=sys.stderr)
        sys.exit(1)
    print("SOAK VERDICT: PASS")
finally:
    proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
PYEOF
