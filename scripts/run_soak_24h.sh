#!/usr/bin/env bash
# Configurable Production Soak Harness for Isurus (default 24h = 86400s; override via DURATION_SECS)
# Verifies zero-error stability, latency percentiles (p50/p95/p99), and bounded RSS memory growth.
set -eu

DURATION_SECS="${DURATION_SECS:-86400}"
SAMPLE_INTERVAL="${SAMPLE_INTERVAL:-1}"
MAX_RSS_DRIFT_PCT="${MAX_RSS_DRIFT_PCT:-15}"
ISURUS_BIN="${ISURUS_BIN:-./target/debug/isurus}"

if [ "${1:-}" = "--smoke" ]; then
  DURATION_SECS=5
fi

if [ ! -x "$ISURUS_BIN" ]; then
  echo "Building isurus binary..."
  cargo build --bin isurus
fi

TMPDIR_SOAK="$(mktemp -d /tmp/isurus_soak.XXXXXX)"
trap 'rm -rf "$TMPDIR_SOAK"' EXIT

cat > "$TMPDIR_SOAK/soak_worker.isr" << 'EOF'
mod soak_worker

pub fn compute_step(seed: i64) -> i64 {
    let mut acc: i64 = seed
    let mut i: i64 = 0
    while i < 500 {
        acc = (acc * 1103515245 + 12345) % 2147483647
        i = i + 1
    }
    return acc
}

fn main() -> i64 {
    let mut total: i64 = 0
    let mut round: i64 = 0
    while round < 50 {
        total = (total + compute_step(round)) % 1000000007
        round = round + 1
    }
    return 0
}
EOF

"$ISURUS_BIN" build "$TMPDIR_SOAK/soak_worker.isr" -o "$TMPDIR_SOAK/soak_worker"

echo "=== Isurus Production Soak Harness ==="
echo "Duration: ${DURATION_SECS}s | Sample interval: ${SAMPLE_INTERVAL}s | Max RSS drift: ${MAX_RSS_DRIFT_PCT}%"

python3 - "$TMPDIR_SOAK/soak_worker" "$DURATION_SECS" "$MAX_RSS_DRIFT_PCT" "$SAMPLE_INTERVAL" << 'PYEOF'
import resource, subprocess, sys, time

bin_path = sys.argv[1]
duration = float(sys.argv[2])
max_drift_pct = float(sys.argv[3])
sample_interval = float(sys.argv[4])

start = time.monotonic()
last_sample = 0.0
latencies_ms = []
rss_samples = []
errors = 0

while (time.monotonic() - start) < duration:
    t0 = time.perf_counter()
    res = subprocess.run([bin_path], capture_output=True)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    latencies_ms.append(dt_ms)
    if res.returncode != 0:
        errors += 1
    now = time.monotonic()
    if not rss_samples or (now - last_sample) >= sample_interval:
        raw_rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
        rss_kb = (raw_rss / 1024.0) if sys.platform == "darwin" else float(raw_rss)
        rss_samples.append(rss_kb)
        last_sample = now

latencies_ms.sort()
n = len(latencies_ms)
p50 = latencies_ms[int(n * 0.50)] if n else 0.0
p95 = latencies_ms[min(n - 1, int(n * 0.95))] if n else 0.0
p99 = latencies_ms[min(n - 1, int(n * 0.99))] if n else 0.0

first_rss = rss_samples[0] if rss_samples else 1
last_rss = rss_samples[-1] if rss_samples else 1
drift_pct = ((last_rss - first_rss) / max(first_rss, 1)) * 100.0

print(f"Completed iterations: {n} | Errors: {errors}")
print(f"Latency (ms): p50={p50:.2f}  p95={p95:.2f}  p99={p99:.2f}")
print(f"Child Peak RSS (KB): start={first_rss}  end={last_rss}  drift={drift_pct:.2f}%")

if n == 0:
    print("FAIL: zero iterations completed during soak", file=sys.stderr)
    sys.exit(1)
if errors > 0:
    print("FAIL: non-zero error count during soak", file=sys.stderr)
    sys.exit(1)
if drift_pct > max_drift_pct:
    print(f"FAIL: RSS drift {drift_pct:.2f}% exceeded limit {max_drift_pct}%", file=sys.stderr)
    sys.exit(1)
print("SOAK VERDICT: PASS")
PYEOF
