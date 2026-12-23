#!/usr/bin/env python3
"""Pure Python 3 stdlib concurrent HTTP/1.1 load benchmark generator."""

import argparse
import http.client
import json
import math
import queue
import sys
import threading
import time
from collections import Counter
from urllib.parse import urlsplit


def read_vmrss_kib(pid):
    """Read VmRSS (KiB) from /proc/<pid>/status, or return None if unavailable."""
    if pid is None:
        return None
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        return int(parts[1])
    except OSError:
        return None
    return None


def percentile(sorted_vals, pct):
    """Compute nearest-rank linear-interpolated percentile from sorted list."""
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return float(sorted_vals[int(k)])
    return float(sorted_vals[f] + (sorted_vals[c] - sorted_vals[f]) * (k - f))


def make_connection(scheme, host, port, timeout):
    if scheme == "https":
        return http.client.HTTPSConnection(host, port, timeout=timeout)
    return http.client.HTTPConnection(host, port, timeout=timeout)


def send_one(conn_holder, scheme, host, port, path, timeout, keep_alive):
    """Perform one GET request and return (ok, status_code, body_bytes, elapsed_ms, err)."""
    t0 = time.perf_counter()
    conn = conn_holder[0]
    try:
        if conn is None:
            conn = make_connection(scheme, host, port, timeout)
            conn_holder[0] = conn
        headers = {"Host": host, "Connection": "keep-alive" if keep_alive else "close"}
        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        body = resp.read()
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        status = resp.status
        # Close if not keep-alive or if server asked to close
        conn_hdr = (resp.getheader("Connection") or "").lower()
        if not keep_alive or "close" in conn_hdr or resp.version == 10:
            conn.close()
            conn_holder[0] = None
        ok = 200 <= status < 400
        return ok, status, len(body), elapsed_ms, None
    except Exception as exc:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
            conn_holder[0] = None
        return False, 0, 0, elapsed_ms, str(exc)


def run_phase(scheme, host, port, path, concurrency, total_requests, duration, timeout, keep_alive):
    """Execute concurrent requests bounded by total_requests or duration."""
    latencies_ms = []
    status_counts = Counter()
    total_bytes = 0
    error_count = 0
    sample_errors = []
    lock = threading.Lock()
    stop_event = threading.Event()
    deadline = (time.perf_counter() + duration) if duration is not None else None

    counter_lock = threading.Lock()
    assigned = [0]

    def next_ticket():
        if total_requests is None:
            return not stop_event.is_set() and (deadline is None or time.perf_counter() < deadline)
        with counter_lock:
            if assigned[0] >= total_requests:
                return False
            assigned[0] += 1
            return True

    def worker():
        conn_holder = [None]
        local_lat = []
        local_status = Counter()
        local_bytes = 0
        local_errors = 0
        local_sample_errors = []
        try:
            while next_ticket():
                if deadline is not None and time.perf_counter() >= deadline:
                    break
                ok, status, nbytes, elapsed_ms, err = send_one(
                    conn_holder, scheme, host, port, path, timeout, keep_alive
                )
                local_lat.append(elapsed_ms)
                local_bytes += nbytes
                if status:
                    local_status[status] += 1
                if not ok:
                    local_errors += 1
                    if err and len(local_sample_errors) < 3:
                        local_sample_errors.append(err)
        finally:
            if conn_holder[0] is not None:
                try:
                    conn_holder[0].close()
                except Exception:
                    pass
        with lock:
            latencies_ms.extend(local_lat)
            status_counts.update(local_status)
            nonlocal total_bytes, error_count
            total_bytes += local_bytes
            error_count += local_errors
            for e in local_sample_errors:
                if len(sample_errors) < 5:
                    sample_errors.append(e)

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(concurrency)]
    t_start = time.perf_counter()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    wall_sec = max(time.perf_counter() - t_start, 1e-9)

    return latencies_ms, status_counts, total_bytes, error_count, wall_sec, sample_errors


def format_markdown(report):
    lat = report["latency_ms"]
    rss = report["rss_kib"]
    lines = [
        "### HTTP Load Benchmark Result",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| URL | `{report['url']}` |",
        f"| Concurrency | {report['concurrency']} |",
        f"| Warmup Requests | {report['warmup']} |",
        f"| Total Requests | {report['total_requests']} |",
        f"| OK Requests | {report['ok_requests']} |",
        f"| Errors | {report['error_count']} |",
        f"| Status Codes | `{json.dumps(report['status_counts'], sort_keys=True)}` |",
        f"| Duration (s) | {report['duration_sec']:.4f} |",
        f"| Throughput (req/s) | {report['req_per_sec']:.2f} |",
        f"| Bytes Total | {report['bytes_total']} |",
        f"| Throughput (bytes/s) | {report['bytes_per_sec']:.2f} |",
        f"| Latency min / mean (ms) | {lat['min']:.3f} / {lat['mean']:.3f} |",
        f"| Latency p50 / p95 / p99 / max (ms) | {lat['p50']:.3f} / {lat['p95']:.3f} / {lat['p99']:.3f} / {lat['max']:.3f} |",
    ]
    if rss["pid"] is not None:
        lines.append(
            f"| PID {rss['pid']} VmRSS before / peak / after (KiB) | "
            f"{rss['before']} / {rss['peak']} / {rss['after']} |"
        )
    if report["sample_errors"]:
        lines.append(f"| Sample Errors | `{'; '.join(report['sample_errors'])}` |")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="Pure Python 3 HTTP/1.1 load benchmark harness")
    parser.add_argument("--url", required=True, help="Target URL (e.g. http://127.0.0.1:18080/json)")
    parser.add_argument("--concurrency", type=int, default=10, help="Concurrent worker threads (default: 10)")
    parser.add_argument("--requests", type=int, default=None, help="Total measured requests")
    parser.add_argument("--duration", type=float, default=None, help="Measured duration in seconds")
    parser.add_argument("--warmup", type=int, default=50, help="Warmup requests before measurement (default: 50)")
    parser.add_argument("--timeout", type=float, default=5.0, help="Per-request socket timeout in seconds")
    parser.add_argument("--pid", type=int, default=None, help="Optional server PID to sample VmRSS (KiB)")
    parser.add_argument("--keep-alive", action="store_true", help="Attempt HTTP/1.1 keep-alive connection reuse")
    parser.add_argument("--format", choices=["json", "markdown", "both"], default="markdown", help="Output format")
    args = parser.parse_args()

    if args.concurrency < 1:
        print("error: --concurrency must be >= 1", file=sys.stderr)
        return 2
    if args.requests is None and args.duration is None:
        args.requests = 1000
    if args.requests is not None and args.requests < 1:
        print("error: --requests must be >= 1", file=sys.stderr)
        return 2
    if args.duration is not None and args.duration <= 0:
        print("error: --duration must be > 0", file=sys.stderr)
        return 2

    parsed = urlsplit(args.url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        print("error: --url must be a valid http:// or https:// URL", file=sys.stderr)
        return 2
    host = parsed.hostname
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    if args.warmup > 0:
        run_phase(scheme, host, port, path, min(args.concurrency, args.warmup), args.warmup, None, args.timeout, args.keep_alive)

    rss_before = read_vmrss_kib(args.pid)
    rss_peak = rss_before
    rss_stop = threading.Event()

    def sample_rss():
        nonlocal rss_peak
        while not rss_stop.is_set():
            val = read_vmrss_kib(args.pid)
            if val is not None and (rss_peak is None or val > rss_peak):
                rss_peak = val
            rss_stop.wait(0.05)

    rss_thread = None
    if args.pid is not None:
        rss_thread = threading.Thread(target=sample_rss, daemon=True)
        rss_thread.start()

    latencies_ms, status_counts, total_bytes, error_count, wall_sec, sample_errors = run_phase(
        scheme, host, port, path, args.concurrency, args.requests, args.duration, args.timeout, args.keep_alive
    )

    rss_stop.set()
    if rss_thread is not None:
        rss_thread.join(timeout=1.0)
    rss_after = read_vmrss_kib(args.pid)
    if rss_after is not None and (rss_peak is None or rss_after > rss_peak):
        rss_peak = rss_after

    lat_sorted = sorted(latencies_ms)
    total_reqs = len(lat_sorted)
    ok_reqs = total_reqs - error_count
    mean_ms = (sum(lat_sorted) / total_reqs) if total_reqs else 0.0

    report = {
        "url": args.url,
        "concurrency": args.concurrency,
        "warmup": args.warmup,
        "keep_alive": args.keep_alive,
        "total_requests": total_reqs,
        "ok_requests": ok_reqs,
        "error_count": error_count,
        "status_counts": {str(k): v for k, v in sorted(status_counts.items())},
        "duration_sec": round(wall_sec, 6),
        "req_per_sec": round(total_reqs / wall_sec, 3),
        "bytes_total": total_bytes,
        "bytes_per_sec": round(total_bytes / wall_sec, 3),
        "latency_ms": {
            "min": round(lat_sorted[0], 4) if lat_sorted else 0.0,
            "mean": round(mean_ms, 4),
            "p50": round(percentile(lat_sorted, 50), 4),
            "p95": round(percentile(lat_sorted, 95), 4),
            "p99": round(percentile(lat_sorted, 99), 4),
            "max": round(lat_sorted[-1], 4) if lat_sorted else 0.0,
        },
        "rss_kib": {
            "pid": args.pid,
            "before": rss_before,
            "peak": rss_peak,
            "after": rss_after,
        },
        "sample_errors": sample_errors,
    }

    if args.format == "json":
        print(json.dumps(report, indent=2))
    elif args.format == "markdown":
        print(format_markdown(report))
    else:
        print(format_markdown(report))
        print()
        print("```json")
        print(json.dumps(report, indent=2))
        print("```")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
