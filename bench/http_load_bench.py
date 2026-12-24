#!/usr/bin/env python3
"""Pure Python 3 stdlib concurrent HTTP/1.1 load benchmark generator."""

import argparse
import datetime
import http.client
import json
import math
import os
import platform
import queue
import socket
import subprocess
import sys
import threading
import time
from collections import Counter
from urllib.parse import urlsplit


def _windows_working_set_kib(pid):
    """Resident set (KiB) for a Windows PID via GetProcessMemoryInfo (no deps)."""
    try:
        import ctypes
        from ctypes import wintypes

        class PROCESS_MEMORY_COUNTERS_EX(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
                ("PrivateUsage", ctypes.c_size_t),
            ]

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return None
        try:
            counters = PROCESS_MEMORY_COUNTERS_EX()
            counters.cb = ctypes.sizeof(counters)
            ok = kernel32.K32GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb)
            if not ok:
                return None
            return int(counters.WorkingSetSize) // 1024
        finally:
            kernel32.CloseHandle(handle)
    except Exception:
        return None


def read_vmrss_kib(pid):
    """Read resident set size (KiB) for a PID, or return None if unavailable.

    Linux: /proc/<pid>/status VmRSS. Windows: GetProcessMemoryInfo working set.
    Other Unix: `ps -o rss= -p <pid>` fallback.
    """
    if pid is None:
        return None
    if sys.platform.startswith("win"):
        return _windows_working_set_kib(pid)
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        return int(parts[1])
        return None
    except OSError:
        pass
    try:
        out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], text=True)
        return int(out.strip())
    except Exception:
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


def run_cell(url, concurrency, requests, duration, timeout, keep_alive, warmup, pid):
    """Run one measured cell (optional warmup + RSS sampling) and return its report dict."""
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("--url must be a valid http:// or https:// URL")
    host = parsed.hostname
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    if warmup > 0:
        run_phase(scheme, host, port, path, min(concurrency, warmup), warmup, None, timeout, keep_alive)

    rss_before = read_vmrss_kib(pid)
    rss_peak = rss_before
    rss_stop = threading.Event()

    def sample_rss():
        nonlocal rss_peak
        while not rss_stop.is_set():
            val = read_vmrss_kib(pid)
            if val is not None and (rss_peak is None or val > rss_peak):
                rss_peak = val
            rss_stop.wait(0.05)

    rss_thread = None
    if pid is not None:
        rss_thread = threading.Thread(target=sample_rss, daemon=True)
        rss_thread.start()

    latencies_ms, status_counts, total_bytes, error_count, wall_sec, sample_errors = run_phase(
        scheme, host, port, path, concurrency, requests, duration, timeout, keep_alive
    )

    rss_stop.set()
    if rss_thread is not None:
        rss_thread.join(timeout=1.0)
    rss_after = read_vmrss_kib(pid)
    if rss_after is not None and (rss_peak is None or rss_after > rss_peak):
        rss_peak = rss_after

    lat_sorted = sorted(latencies_ms)
    total_reqs = len(lat_sorted)
    ok_reqs = total_reqs - error_count
    mean_ms = (sum(lat_sorted) / total_reqs) if total_reqs else 0.0

    return {
        "url": url,
        "concurrency": concurrency,
        "warmup": warmup,
        "keep_alive": keep_alive,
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
            "pid": pid,
            "before": rss_before,
            "peak": rss_peak,
            "after": rss_after,
        },
        "sample_errors": sample_errors,
    }


def _tool_version(argv):
    try:
        out = subprocess.check_output(argv, text=True, stderr=subprocess.STDOUT, timeout=20)
        return out.strip().splitlines()[0] if out.strip() else "unavailable"
    except Exception:
        return None


def _wait_ready(host, port, timeout_s):
    deadline = time.perf_counter() + timeout_s
    while time.perf_counter() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def _na_cell(target, mode, concurrency, reason):
    return {
        "target": target,
        "mode": mode,
        "concurrency": concurrency,
        "rps": None,
        "p50_ms": None,
        "p95_ms": None,
        "p99_ms": None,
        "max_ms": None,
        "rss_kib": None,
        "errors": None,
        "reason": reason,
    }


def _cell_from_report(report, target, mode, concurrency):
    return {
        "target": target,
        "mode": mode,
        "concurrency": concurrency,
        "rps": report["req_per_sec"],
        "p50_ms": report["latency_ms"]["p50"],
        "p95_ms": report["latency_ms"]["p95"],
        "p99_ms": report["latency_ms"]["p99"],
        "max_ms": report["latency_ms"]["max"],
        "rss_kib": report["rss_kib"]["peak"],
        "errors": report["error_count"],
        "reason": None if report["error_count"] == 0 else "runtime_error",
    }


def _matrix_markdown(meta, results):
    lines = [
        "# HTTP/JSON Load Benchmark Matrix",
        "",
        f"- Host: `{meta['platform']}` ({meta['cpu_count']} logical CPUs)",
        f"- Modes: {', '.join('`' + m + '`' for m in meta['connection_modes'])}; "
        f"concurrency: {', '.join(str(c) for c in meta['concurrency'])}",
        f"- Requests/warmup: `{meta['requests']}` / `{meta['warmup']}`; timeout `{meta['timeout_s']}s`",
        f"- Timestamp (UTC): `{meta['timestamp_utc']}`",
        "",
        "| Target | Mode | c | Req/s | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | Errors | RSS Peak (KiB) | Note |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    for cell in results:
        def fmt(key, spec):
            v = cell.get(key)
            return "N/A" if v is None else format(v, spec)

        lines.append(
            f"| `{cell['target']}` | `{cell['mode']}` | {cell['concurrency']} | "
            f"{fmt('rps', '.1f')} | {fmt('p50_ms', '.2f')} | {fmt('p95_ms', '.2f')} | "
            f"{fmt('p99_ms', '.2f')} | {fmt('max_ms', '.2f')} | {fmt('errors', 'd')} | "
            f"{fmt('rss_kib', 'd')} | {cell.get('reason') or ''} |"
        )
    return "\n".join(lines)


def matrix_main(args):
    """Run the full target x mode x concurrency matrix against prebuilt server binaries."""
    concs = [int(c) for c in str(args.concurrency).split(",") if c.strip()]
    modes = ["keep-alive", "close"] if args.mode == "both" else [args.mode]
    requests = args.requests if args.requests is not None else 2000
    suffix = ".exe" if sys.platform.startswith("win") else ""
    specs = [
        ("isurus", "server_isurus", 18380),
        ("c99", "server_c99", 18081),
        ("rust-std", "server_rust_std", 18082),
        ("go-nethttp", "server_go_nethttp", 18083),
    ]
    if args.include_axum:
        specs.append(("rust-axum", "server_rust_axum", 18084))

    results = []
    for target, binname, port in specs:
        exe = os.path.join(args.bin_dir, binname + suffix)
        if not os.path.isfile(exe):
            for mode in modes:
                for c in concs:
                    results.append(_na_cell(target, mode, c, "not_run (binary missing)"))
            continue
        argv = [exe] if target == "isurus" else [exe, str(port)]
        proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            if not _wait_ready("127.0.0.1", port, 5.0):
                for mode in modes:
                    for c in concs:
                        results.append(_na_cell(target, mode, c, "runtime_error (server not ready)"))
                continue
            for mode in modes:
                for c in concs:
                    report = run_cell(
                        f"http://127.0.0.1:{port}/json",
                        c,
                        requests,
                        None,
                        args.timeout,
                        mode == "keep-alive",
                        args.warmup,
                        proc.pid,
                    )
                    results.append(_cell_from_report(report, target, mode, c))
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    meta = {
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "platform": platform.platform(),
        "cpu_model": platform.processor() or "unknown",
        "cpu_count": os.cpu_count(),
        "mode": "fixed-requests",
        "requests": requests,
        "warmup": args.warmup,
        "timeout_s": args.timeout,
        "connection_modes": modes,
        "concurrency": concs,
        "cpu_governor": "unavailable",
        "cpu_affinity": "none",
        "compilers": {
            "isurus": args.isurus,
            "cc": args.cc,
            "rustc": args.rustc,
            "go": args.go,
        },
        "versions": {
            "isurus": _tool_version([args.isurus, "--version"]) if args.isurus else None,
            "cc": _tool_version([args.cc, "--version"]) if args.cc else None,
            "rustc": _tool_version([args.rustc, "--version"]) if args.rustc else None,
            "go": _tool_version([args.go, "version"]) if args.go else None,
        },
        "notes": [
            "Servers that always send 'Connection: close' (rust-std, go-nethttp) do not benefit from keep-alive mode.",
        ],
    }
    artifact = {"meta": meta, "results": results}
    markdown = _matrix_markdown(meta, results)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(artifact, f, indent=2)
        print(f"wrote {args.json}")
    if args.md:
        with open(args.md, "w", encoding="utf-8") as f:
            f.write(markdown + "\n")
        print(f"wrote {args.md}")
    print(markdown)
    return 0


def main():
    parser = argparse.ArgumentParser(description="Pure Python 3 HTTP/1.1 load benchmark harness")
    parser.add_argument("--url", help="Target URL (e.g. http://127.0.0.1:18080/json) for single-cell mode")
    parser.add_argument("--concurrency", type=str, default="10", help="Concurrency: one level (single-cell) or comma-separated levels (matrix mode)")
    parser.add_argument("--requests", type=int, default=None, help="Total measured requests")
    parser.add_argument("--duration", type=float, default=None, help="Measured duration in seconds")
    parser.add_argument("--warmup", type=int, default=50, help="Warmup requests before measurement (default: 50)")
    parser.add_argument("--timeout", type=float, default=5.0, help="Per-request socket timeout in seconds")
    parser.add_argument("--pid", type=int, default=None, help="Optional server PID to sample VmRSS (KiB)")
    parser.add_argument("--keep-alive", action="store_true", help="Attempt HTTP/1.1 keep-alive connection reuse")
    parser.add_argument("--format", choices=["json", "markdown", "both"], default="markdown", help="Output format")
    # Matrix mode (target x mode x concurrency) against prebuilt server binaries.
    parser.add_argument("--bin-dir", help="Matrix mode: directory containing server_isurus/server_c99/server_rust_std/server_go_nethttp binaries")
    parser.add_argument("--isurus", help="Matrix mode: path to the isurus compiler (metadata only)")
    parser.add_argument("--cc", help="Matrix mode: C compiler command (metadata only)")
    parser.add_argument("--rustc", help="Matrix mode: rustc command (metadata only)")
    parser.add_argument("--go", help="Matrix mode: go command (metadata only)")
    parser.add_argument("--mode", choices=["both", "keep-alive", "close"], default="both", help="Matrix mode: connection mode(s) to run")
    parser.add_argument("--include-axum", action="store_true", help="Matrix mode: include optional rust-axum target")
    parser.add_argument("--json", help="Matrix mode: write the JSON artifact here")
    parser.add_argument("--md", help="Matrix mode: write the Markdown report here")
    args = parser.parse_args()

    if args.bin_dir:
        return matrix_main(args)

    args.concurrency = int(args.concurrency)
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

    if not args.url:
        print("error: --url is required unless --bin-dir (matrix mode) is given", file=sys.stderr)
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
