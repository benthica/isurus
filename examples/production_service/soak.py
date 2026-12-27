#!/usr/bin/env python3
"""
Isurus Production Service 24h Soak Test Harness (zero external dependencies).

Drives concurrent mixed CRUD traffic (healthz, readyz, POST/GET/PATCH/LIST/DELETE /tasks)
against the compiled `--os-sandbox-strict` binary, verifies derived Ord sorting and
kernel seccomp-bpf status, and records RSS (KiB), open FDs, throughput, error rate,
and p50/p95/p99/max latency over short verification runs or full 24h (86400s) soaks.
"""

from __future__ import annotations

import argparse
import csv
import http.client
import json
import math
import os
import random
import signal
import socket
import subprocess
import sys
import threading
import time
from typing import Any, Callable


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def read_proc_metrics(pid: int) -> dict[str, int | None]:
    rss_kib: int | None = None
    open_fds: int | None = None
    seccomp: int | None = None
    threads: int | None = None

    status_path = f"/proc/{pid}/status"
    if os.path.exists(status_path):
        try:
            with open(status_path, "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        parts = line.split()
                        if len(parts) >= 2:
                            rss_kib = int(parts[1])
                    elif line.startswith("Seccomp:"):
                        parts = line.split()
                        if len(parts) >= 2:
                            seccomp = int(parts[1])
                    elif line.startswith("Threads:"):
                        parts = line.split()
                        if len(parts) >= 2:
                            threads = int(parts[1])
        except OSError:
            pass

    fd_dir = f"/proc/{pid}/fd"
    if os.path.isdir(fd_dir):
        try:
            open_fds = len(os.listdir(fd_dir))
        except OSError:
            pass

    if rss_kib is None:
        try:
            out = subprocess.check_output(
                ["ps", "-o", "rss=", "-p", str(pid)],
                stderr=subprocess.DEVNULL,
                text=True,
            ).strip()
            if out:
                rss_kib = int(out)
        except Exception:
            pass

    return {
        "rss_kib": rss_kib,
        "open_fds": open_fds,
        "seccomp": seccomp,
        "threads": threads,
    }


def percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    k = (len(sorted_vals) - 1) * (p / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return sorted_vals[int(k)]
    return sorted_vals[f] * (c - k) + sorted_vals[c] * (k - f)


class BoundedReservoir:
    """O(1)-memory reservoir for latency percentiles across 24h+ soak runs."""

    def __init__(self, capacity: int = 50000) -> None:
        self.capacity = capacity
        self.samples: list[float] = []
        self.seen: int = 0
        self.max_val: float = 0.0
        self._rng = random.Random(0x50A4C0DE)

    def add(self, val: float) -> None:
        self.seen += 1
        if val > self.max_val:
            self.max_val = val
        if len(self.samples) < self.capacity:
            self.samples.append(val)
        else:
            j = self._rng.randint(0, self.seen - 1)
            if j < self.capacity:
                self.samples[j] = val

    def snapshot(self) -> dict[str, float]:
        if not self.samples:
            return {"p50": 0.0, "p95": 0.0, "p99": 0.0, "max": 0.0}
        s = sorted(self.samples)
        return {
            "p50": round(percentile(s, 50.0), 3),
            "p95": round(percentile(s, 95.0), 3),
            "p99": round(percentile(s, 99.0), 3),
            "max": round(self.max_val, 3),
        }

    def reset(self) -> None:
        self.samples.clear()
        self.seen = 0
        self.max_val = 0.0


class SoakStats:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.total_reqs = 0
        self.total_errors = 0
        self.window_reqs = 0
        self.window_errors = 0
        self.window_lat = BoundedReservoir(capacity=20000)
        self.overall_lat = BoundedReservoir(capacity=100000)
        self.order_checks = 0
        self.order_failures = 0
        self.error_samples: list[str] = []

    def record(self, latency_ms: float, ok: bool, err_msg: str = "") -> None:
        with self.lock:
            self.total_reqs += 1
            self.window_reqs += 1
            self.window_lat.add(latency_ms)
            self.overall_lat.add(latency_ms)
            if not ok:
                self.total_errors += 1
                self.window_errors += 1
                if err_msg and len(self.error_samples) < 20:
                    self.error_samples.append(err_msg)

    def record_order_check(self, ok: bool) -> None:
        with self.lock:
            self.order_checks += 1
            if not ok:
                self.order_failures += 1

    def drain_window(self) -> dict[str, Any]:
        with self.lock:
            snap = {
                "total_reqs": self.total_reqs,
                "total_errors": self.total_errors,
                "window_reqs": self.window_reqs,
                "window_errors": self.window_errors,
                "lat": self.window_lat.snapshot(),
            }
            self.window_reqs = 0
            self.window_errors = 0
            self.window_lat.reset()
            return snap

    def final_summary(self) -> dict[str, Any]:
        with self.lock:
            return {
                "total_reqs": self.total_reqs,
                "total_errors": self.total_errors,
                "error_rate": (
                    round(self.total_errors / self.total_reqs, 6)
                    if self.total_reqs > 0
                    else 1.0
                ),
                "lat": self.overall_lat.snapshot(),
                "order_checks": self.order_checks,
                "order_failures": self.order_failures,
                "error_samples": list(self.error_samples),
            }


def http_request(
    conn: http.client.HTTPConnection,
    method: str,
    path: str,
    body: str | None = None,
) -> tuple[int, str, dict[str, str], float]:
    headers = {"Connection": "keep-alive"}
    payload = None
    if body is not None:
        payload = body.encode("utf-8")
        headers["Content-Type"] = "application/json"
    t0 = time.perf_counter_ns()
    conn.request(method, path, body=payload, headers=headers)
    resp = conn.getresponse()
    raw = resp.read().decode("utf-8", errors="replace")
    dt_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
    hdrs = {k.lower(): v for k, v in resp.getheaders()}
    return resp.status, raw, hdrs, dt_ms


def worker_loop(
    worker_id: int,
    host: str,
    port: int,
    stop_evt: threading.Event,
    stats: SoakStats,
    expected_mode: str | None,
) -> None:
    conn = http.client.HTTPConnection(host, port, timeout=5.0)
    seq = 0
    while not stop_evt.is_set():
        seq += 1
        try:
            # 1. Health & readiness probe periodically
            if seq % 10 == 1:
                st, _, _, ms = http_request(conn, "GET", "/healthz")
                stats.record(ms, st == 200, f"GET /healthz -> {st}")
                st, body, _, ms = http_request(conn, "GET", "/readyz")
                ready = st == 200 and (
                    expected_mode is None or json.loads(body).get("mode") == expected_mode
                )
                stats.record(ms, ready, f"GET /readyz -> {st}, expected mode={expected_mode}")

            # 2. Create task
            prio = ((worker_id + seq) % 5) + 1
            create_payload = json.dumps(
                {
                    "priority": prio,
                    "title": f"soak-w{worker_id}-s{seq}",
                    "notes": f"iter-{seq}",
                }
            )
            st, body, hdrs, ms = http_request(conn, "POST", "/tasks", create_payload)
            if st != 201 or "x-content-hash" not in hdrs:
                stats.record(ms, False, f"POST /tasks -> {st}: {body[:120]}")
                continue
            stats.record(ms, True)
            created = json.loads(body)
            task_id = created["id"]

            # 3. Get task by ID
            st, body, _, ms = http_request(conn, "GET", f"/tasks/{task_id}")
            ok = st == 200 and json.loads(body).get("id") == task_id
            stats.record(ms, ok, f"GET /tasks/{task_id} -> {st}")

            # 4. Patch task (exercises PostgreSQL FOR UPDATE transaction or atomic memory update)
            patch_payload = json.dumps(
                {"status": "done", "priority": (prio % 5) + 1, "notes": None}
            )
            st, body, _, ms = http_request(
                conn, "PATCH", f"/tasks/{task_id}", patch_payload
            )
            ok = st == 200 and json.loads(body).get("status") == "done"
            stats.record(ms, ok, f"PATCH /tasks/{task_id} -> {st}")

            # 5. List tasks and verify derived Ord (priority ASC, id ASC)
            if seq % 5 == 0:
                st, body, hdrs, ms = http_request(conn, "GET", "/tasks")
                if st == 200 and "x-content-hash" in hdrs:
                    stats.record(ms, True)
                    items = json.loads(body).get("items", [])
                    keys = [(it["priority"], it["id"]) for it in items]
                    stats.record_order_check(keys == sorted(keys))
                else:
                    stats.record(ms, False, f"GET /tasks -> {st}")

            # 6. Delete task so 24h soak keeps table/store size bounded
            st, _, _, ms = http_request(conn, "DELETE", f"/tasks/{task_id}")
            stats.record(ms, st == 200, f"DELETE /tasks/{task_id} -> {st}")

        except Exception as exc:
            stats.record(0.0, False, f"worker-{worker_id} exc: {exc}")
            try:
                conn.close()
            except Exception:
                pass
            conn = http.client.HTTPConnection(host, port, timeout=5.0)
            time.sleep(0.05)

    try:
        conn.close()
    except Exception:
        pass


def wait_healthy(host: str, port: int, proc: subprocess.Popen[Any] | None,
                 timeout_s: float = 15.0, *, expected_mode: str | None = None) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f"server exited early with code {proc.returncode}")
        try:
            conn = http.client.HTTPConnection(host, port, timeout=1.0)
            try:
                status, body, _, _ = http_request(conn, "GET", "/readyz" if expected_mode else "/healthz")
            finally:
                conn.close()
            if status == 200 and (expected_mode is None or json.loads(body).get("mode") == expected_mode):
                return
        except Exception:
            pass
        time.sleep(0.05)
    mode = f" in {expected_mode} mode" if expected_mode else ""
    raise RuntimeError(f"server did not become healthy{mode} on {host}:{port} within {timeout_s}s")


def linear_slope_per_hour(points: list[tuple[float, float]]) -> float:
    if len(points) < 2:
        return 0.0
    n = float(len(points))
    sx = sum(x for x, _ in points)
    sy = sum(y for _, y in points)
    sxx = sum(x * x for x, _ in points)
    sxy = sum(x * y for x, y in points)
    denom = n * sxx - sx * sx
    if abs(denom) < 1e-9:
        return 0.0
    slope_per_sec = (n * sxy - sx * sy) / denom
    return round(slope_per_sec * 3600.0, 2)


def main(
    argv: list[str] | None = None,
    *,
    expected_mode: str | None = None,
    sample_cluster: Callable[[float], None] | None = None,
) -> int:
    ap = argparse.ArgumentParser(description="Isurus Production Service 24h Soak Test Harness")
    ap.add_argument("--binary", help="Path to compiled prod_service binary to spawn")
    ap.add_argument("--host", default="127.0.0.1", help="Target host (default: 127.0.0.1)")
    ap.add_argument("--port", type=int, default=0, help="Target port (0 = auto free port when spawning)")
    ap.add_argument("--pid", type=int, default=0, help="Existing server PID to monitor (when not using --binary)")
    ap.add_argument("--workers", type=int, default=4, help="Server worker threads when spawning (default: 4)")
    ap.add_argument("--concurrency", type=int, default=8, help="Concurrent client threads (default: 8)")
    ap.add_argument("--duration", type=float, default=15.0, help="Total soak duration in seconds (86400 for 24h)")
    ap.add_argument("--warmup", type=float, default=3.0, help="Warmup seconds before RSS/FD baseline")
    ap.add_argument("--sample-interval", type=float, default=3.0, help="Metrics sampling interval in seconds")
    ap.add_argument("--max-error-rate", type=float, default=0.001, help="Max allowed error rate (default: 0.001)")
    ap.add_argument("--max-p99-ms", type=float, default=50.0, help="Max allowed p99 latency in ms (default: 50.0)")
    ap.add_argument("--max-rss-growth-kib", type=int, default=32768, help="Max allowed RSS growth after warmup in KiB (default: 32768)")
    ap.add_argument("--max-fd-growth", type=int, default=32, help="Max allowed open FD growth after warmup (default: 32)")
    ap.add_argument("--no-require-seccomp", action="store_true", help="Do not fail if Linux Seccomp != 2")
    ap.add_argument("--report-csv", help="Write time-series CSV samples to this path")
    ap.add_argument("--report-json", help="Write structured JSON report to this path")
    args = ap.parse_args(argv)

    proc: subprocess.Popen[Any] | None = None
    target_pid = args.pid
    port = args.port

    if args.binary:
        if port == 0:
            port = find_free_port()
        env = os.environ.copy()
        env["BIND_HOST"] = args.host
        env["PORT"] = str(port)
        env["WORKERS"] = str(args.workers)
        proc = subprocess.Popen(
            [args.binary],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        target_pid = proc.pid
    elif port == 0:
        print("error: specify --binary or --port", file=sys.stderr)
        return 2

    stop_evt = threading.Event()

    def _handle_sig(_sig: int, _frame: Any) -> None:
        stop_evt.set()

    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)

    samples: list[dict[str, Any]] = []
    stats = SoakStats()
    threads: list[threading.Thread] = []

    failures: list[str] = []
    try:
        try:
            wait_healthy(args.host, port, proc, expected_mode=expected_mode)
            if sample_cluster and not stop_evt.is_set():
                sample_cluster(0.0)
        except RuntimeError as exc:
            if not sample_cluster:
                raise
            failures.append(str(exc))
        init_metrics = read_proc_metrics(target_pid) if target_pid else {}
        seccomp_mode = init_metrics.get("seccomp")

        print(
            f"[soak] target=http://{args.host}:{port} pid={target_pid or 'external'} "
            f"concurrency={args.concurrency} duration={args.duration}s warmup={args.warmup}s "
            f"seccomp={seccomp_mode}"
        )

        if not failures and not stop_evt.is_set():
            for wid in range(args.concurrency):
                t = threading.Thread(
                    target=worker_loop,
                    args=(wid, args.host, port, stop_evt, stats, expected_mode),
                    daemon=True,
                )
                t.start()
                threads.append(t)

        t_start = time.monotonic()
        last_sample = t_start

        while not failures and not stop_evt.is_set():
            next_sample = min(last_sample + args.sample_interval, t_start + args.duration)
            sleep_for = max(0.0, next_sample - time.monotonic())
            if stop_evt.wait(sleep_for):
                break
            now = time.monotonic()
            elapsed = now - t_start
            dt = max(0.001, now - last_sample)
            last_sample = now

            if proc is not None and proc.poll() is not None:
                raise RuntimeError(f"server crashed during soak (exit={proc.returncode})")

            win = stats.drain_window()
            pm = read_proc_metrics(target_pid) if target_pid else {}
            row = {
                "elapsed_s": round(elapsed, 2),
                "total_reqs": win["total_reqs"],
                "window_rps": round(win["window_reqs"] / dt, 1),
                "window_errors": win["window_errors"],
                "p50_ms": win["lat"]["p50"],
                "p95_ms": win["lat"]["p95"],
                "p99_ms": win["lat"]["p99"],
                "max_ms": win["lat"]["max"],
                "rss_kib": pm.get("rss_kib"),
                "open_fds": pm.get("open_fds"),
                "threads": pm.get("threads"),
            }
            samples.append(row)
            print(
                f"  t={row['elapsed_s']:7.1f}s | reqs={row['total_reqs']:8d} | "
                f"rps={row['window_rps']:7.1f} | err={row['window_errors']:3d} | "
                f"p50={row['p50_ms']:5.2f}ms p95={row['p95_ms']:5.2f}ms p99={row['p99_ms']:5.2f}ms | "
                f"rss={row['rss_kib']}KiB | fds={row['open_fds']}"
            )
            if sample_cluster:
                try:
                    sample_cluster(elapsed)
                except RuntimeError as exc:
                    failures.append(str(exc))
            if elapsed >= args.duration:
                break

        traffic_duration = time.monotonic() - t_start if threads else 0.0
        if stop_evt.is_set() or traffic_duration < args.duration:
            failures.append("requested soak duration did not complete")
        stop_evt.set()
        for t in threads:
            t.join(timeout=5.0)

        actual_duration = max(0.001, traffic_duration)
        final = stats.final_summary()
        avg_rps = round(final["total_reqs"] / actual_duration, 1)

        post_warmup = [s for s in samples if s["elapsed_s"] >= args.warmup] or samples
        rss_points = [
            (s["elapsed_s"], float(s["rss_kib"]))
            for s in post_warmup
            if s["rss_kib"] is not None
        ]
        fd_vals = [int(s["open_fds"]) for s in post_warmup if s["open_fds"] is not None]

        rss_start = int(rss_points[0][1]) if rss_points else None
        rss_end = int(rss_points[-1][1]) if rss_points else None
        rss_max = int(max(v for _, v in rss_points)) if rss_points else None
        rss_growth = (rss_end - rss_start) if (rss_start is not None and rss_end is not None) else None
        rss_slope_kib_hr = linear_slope_per_hour(rss_points)

        fd_start = fd_vals[0] if fd_vals else None
        fd_end = fd_vals[-1] if fd_vals else None
        fd_max = max(fd_vals) if fd_vals else None
        fd_growth = (fd_max - fd_start) if (fd_start is not None and fd_max is not None) else None

        if final["total_reqs"] == 0:
            failures.append("zero requests completed")
        if final["total_errors"] > args.max_error_rate * final["total_reqs"]:
            raw_error_rate = final["total_errors"] / final["total_reqs"]
            failures.append(
                f"error_rate {raw_error_rate:.8g} > {args.max_error_rate}"
            )
        if final["order_failures"] > 0:
            failures.append(f"Ord sort verification failed {final['order_failures']} times")
        if final["lat"]["p99"] > args.max_p99_ms:
            failures.append(f"p99 {final['lat']['p99']}ms > {args.max_p99_ms}ms")
        if rss_growth is not None and rss_growth > args.max_rss_growth_kib:
            failures.append(f"RSS grew by {rss_growth} KiB > {args.max_rss_growth_kib} KiB")
        if fd_growth is not None and fd_growth > args.max_fd_growth:
            failures.append(f"FD grew by {fd_growth} > {args.max_fd_growth}")
        if (
            sys.platform.startswith("linux")
            and args.binary
            and not args.no_require_seccomp
            and seccomp_mode != 2
        ):
            failures.append(f"expected Linux Seccomp=2 (BPF), observed {seccomp_mode}")

        report = {
            "passed": len(failures) == 0,
            "failures": failures,
            "config": {
                "duration_s": round(traffic_duration, 2),
                "requested_duration_s": args.duration,
                "warmup_s": args.warmup,
                "concurrency": args.concurrency,
                "workers": args.workers,
                "seccomp_mode": seccomp_mode,
            },
            "throughput": {
                "total_reqs": final["total_reqs"],
                "avg_rps": avg_rps,
                "total_errors": final["total_errors"],
                "error_rate": final["error_rate"],
                "order_checks": final["order_checks"],
                "order_failures": final["order_failures"],
            },
            "latency_ms": final["lat"],
            "resources": {
                "rss_warmup_kib": rss_start,
                "rss_end_kib": rss_end,
                "rss_max_kib": rss_max,
                "rss_growth_kib": rss_growth,
                "rss_slope_kib_per_hour": rss_slope_kib_hr,
                "fd_warmup": fd_start,
                "fd_end": fd_end,
                "fd_max": fd_max,
                "fd_growth": fd_growth,
            },
            "error_samples": final["error_samples"],
        }

        if args.report_csv:
            with open(args.report_csv, "w", newline="", encoding="utf-8") as cf:
                writer = csv.DictWriter(
                    cf,
                    fieldnames=[
                        "elapsed_s",
                        "total_reqs",
                        "window_rps",
                        "window_errors",
                        "p50_ms",
                        "p95_ms",
                        "p99_ms",
                        "max_ms",
                        "rss_kib",
                        "open_fds",
                        "threads",
                    ],
                )
                writer.writeheader()
                writer.writerows(samples)

        if args.report_json:
            with open(args.report_json, "w", encoding="utf-8") as jf:
                json.dump(report, jf, indent=2)

        print("\n=== SOAK SUMMARY ===")
        print(f"Verdict:     {'PASS' if report['passed'] else 'FAIL'}")
        print(f"Duration:    {report['config']['duration_s']}s (concurrency={args.concurrency}, seccomp={seccomp_mode})")
        print(f"Throughput:  {final['total_reqs']} reqs ({avg_rps} req/s), errors={final['total_errors']} ({final['error_rate']*100:.4f}%)")
        print(f"Latency:     p50={final['lat']['p50']}ms  p95={final['lat']['p95']}ms  p99={final['lat']['p99']}ms  max={final['lat']['max']}ms")
        print(f"Memory RSS:  warmup={rss_start} KiB -> end={rss_end} KiB (max={rss_max} KiB, delta={rss_growth} KiB, slope={rss_slope_kib_hr} KiB/h)")
        print(f"Open FDs:    warmup={fd_start} -> end={fd_end} (max={fd_max}, delta={fd_growth})")
        print(f"Ord checks:  {final['order_checks']} passed={final['order_checks'] - final['order_failures']} failed={final['order_failures']}")
        if failures:
            for item in failures:
                print(f"  [FAIL] {item}", file=sys.stderr)
            return 1
        return 0
    finally:
        stop_evt.set()
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2.0)


if __name__ == "__main__":
    raise SystemExit(main())
