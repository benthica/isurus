#!/usr/bin/env python3
"""Linux load & soak test harness for Isurus HTTP/1.1 chunked, HTTP/2 framing, and native TLS.

Pure Python 3 stdlib (no third-party packages). Measures:
  - Throughput (req/s), success/error counts
  - Latency percentiles (p50 / p95 / p99 / min / max ms)
  - Target process RSS (KiB) via /proc/<pid>/status (VmRSS)
  - Open file descriptors via /proc/<pid>/fd
  - OLS slope & monotonic-leak heuristic on RSS and FD count

Comparison hooks:
  --target isurus-c99   Build & run bench/soak/soak_server.c (chunked + h2c + optional OpenSSL TLS)
  --target c99          Build & run bench/http_baselines/c99_server.c (HTTP/1.1 /health,/json)
  --target rust         Build & run bench/http_baselines/rust_server.rs (if rustc is available)
  --target go           Build & run bench/http_baselines/go_server.go (if go is available)
  --target custom       Run arbitrary server via --cmd "<command with {port}>"
"""

import argparse
import http.client
import json
import math
import os
import re
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
H2_FRAME_DATA = 0x00
H2_FRAME_HEADERS = 0x01
H2_FRAME_SETTINGS = 0x04
H2_FRAME_PING = 0x06
H2_FRAME_GOAWAY = 0x07
H2_FLAG_ACK = 0x01
H2_FLAG_END_STREAM = 0x01
H2_FLAG_END_HEADERS = 0x04


def find_repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def read_rss_kib(pid: int):
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except OSError:
        return None
    return None


def read_fd_count(pid: int):
    try:
        return len(os.listdir(f"/proc/{pid}/fd"))
    except OSError:
        return None


def percentile(sorted_vals, pct: float) -> float:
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


def linear_slope(xs, ys) -> float:
    n = len(xs)
    if n < 2:
        return 0.0
    mx = sum(xs) / n
    my = sum(ys) / n
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    den = sum((x - mx) ** 2 for x in xs)
    return (num / den) if den > 0 else 0.0


def is_monotonic_increasing(vals, min_delta: float = 0.0) -> bool:
    if len(vals) < 3:
        return False
    increases = sum(1 for a, b in zip(vals, vals[1:]) if b > a)
    non_decreases = sum(1 for a, b in zip(vals, vals[1:]) if b >= a)
    return non_decreases == len(vals) - 1 and increases >= 2 and (vals[-1] - vals[0]) > min_delta


def detect_openssl_dev() -> bool:
    return Path("/usr/include/openssl/ssl.h").exists()


def generate_self_signed_cert(out_dir: Path):
    cert = out_dir / "cert.pem"
    key = out_dir / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return cert, key


def wait_for_port(port: int, timeout_s: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def h2_pack_frame(ftype: int, flags: int, stream_id: int, payload: bytes) -> bytes:
    plen = len(payload)
    hdr = bytes([(plen >> 16) & 0xFF, (plen >> 8) & 0xFF, plen & 0xFF, ftype, flags])
    hdr += struct.pack("!I", stream_id & 0x7FFFFFFF)
    return hdr + payload


def recv_exact(sock, n: int) -> bytes:
    out = bytearray()
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            raise EOFError("socket closed prematurely")
        out.extend(chunk)
    return bytes(out)


def h2_read_frame(sock):
    hdr = recv_exact(sock, 9)
    plen = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2]
    ftype = hdr[3]
    flags = hdr[4]
    sid = struct.unpack("!I", hdr[5:9])[0] & 0x7FFFFFFF
    payload = recv_exact(sock, plen) if plen > 0 else b""
    return ftype, flags, sid, payload


class ProcSampler:
    def __init__(self, pid: int, interval_s: float):
        self.pid = pid
        self.interval_s = interval_s
        self.samples = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._t0 = time.monotonic()

    def start(self):
        self._sample_once()
        self._thread.start()

    def _sample_once(self):
        t = time.monotonic() - self._t0
        rss = read_rss_kib(self.pid)
        fds = read_fd_count(self.pid)
        if rss is not None or fds is not None:
            self.samples.append({"t_s": round(t, 3), "rss_kib": rss, "fd_count": fds})

    def _run(self):
        while not self._stop.wait(self.interval_s):
            self._sample_once()

    def stop(self):
        self._stop.set()
        self._thread.join(timeout=2.0)
        self._sample_once()

    def summarize(self, max_rss_slope_kib_s: float, max_fd_slope_s: float):
        rss_xs = [s["t_s"] for s in self.samples if s["rss_kib"] is not None]
        rss_ys = [s["rss_kib"] for s in self.samples if s["rss_kib"] is not None]
        fd_xs = [s["t_s"] for s in self.samples if s["fd_count"] is not None]
        fd_ys = [s["fd_count"] for s in self.samples if s["fd_count"] is not None]

        rss_slope = linear_slope(rss_xs, rss_ys)
        fd_slope = linear_slope(fd_xs, fd_ys)
        rss_leak = is_monotonic_increasing(rss_ys, min_delta=256.0) and rss_slope > max_rss_slope_kib_s
        fd_leak = is_monotonic_increasing(fd_ys, min_delta=2.0) and fd_slope > max_fd_slope_s

        return {
            "sample_count": len(self.samples),
            "rss_kib_start": rss_ys[0] if rss_ys else None,
            "rss_kib_end": rss_ys[-1] if rss_ys else None,
            "rss_kib_peak": max(rss_ys) if rss_ys else None,
            "rss_slope_kib_per_s": round(rss_slope, 3),
            "rss_leak_detected": bool(rss_leak),
            "fd_start": fd_ys[0] if fd_ys else None,
            "fd_end": fd_ys[-1] if fd_ys else None,
            "fd_peak": max(fd_ys) if fd_ys else None,
            "fd_slope_per_s": round(fd_slope, 3),
            "fd_leak_detected": bool(fd_leak),
            "samples": self.samples,
        }


def run_cl_te_smuggling_check(port: int, use_tls: bool = False) -> bool:
    raw = socket.create_connection(("127.0.0.1", port), timeout=3.0)
    try:
        sock = raw
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(raw, server_hostname="127.0.0.1")
        payload = (
            b"POST /echo-chunked HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Content-Length: 5\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Connection: close\r\n\r\n"
            b"0\r\n\r\n"
        )
        sock.sendall(payload)
        resp = sock.recv(4096)
        sock.close()
        return b"400 Bad Request" in resp
    except OSError:
        raw.close()
        return False


def worker_http1(port: int, stop_at: float, use_tls: bool, path: str, chunked_post: bool, out_lats: list, out_errs: list):
    local_lats = []
    local_errs = 0
    ctx = None
    if use_tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    chunk_payload = b"5\r\nhello\r\n1\r\n-\r\n5\r\nworld\r\n0\r\n\r\n"
    while time.monotonic() < stop_at:
        t0 = time.monotonic()
        conn = None
        try:
            if use_tls:
                conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=3.0, context=ctx)
            else:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
            if chunked_post:
                conn.putrequest("POST", "/echo-chunked")
                conn.putheader("Transfer-Encoding", "chunked")
                conn.putheader("Content-Type", "text/plain")
                conn.putheader("Connection", "close")
                conn.endheaders()
                conn.send(chunk_payload)
            else:
                conn.request("GET", path, headers={"Connection": "close"})
            resp = conn.getresponse()
            body = resp.read()
            if resp.status != 200 or not body:
                local_errs += 1
            elif chunked_post and b"hello-world" not in body:
                local_errs += 1
            else:
                local_lats.append((time.monotonic() - t0) * 1000.0)
        except Exception:
            local_errs += 1
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
    out_lats.extend(local_lats)
    out_errs.append(local_errs)


def worker_h2c(port: int, stop_at: float, use_tls: bool, out_lats: list, out_errs: list):
    local_lats = []
    local_errs = 0
    ctx = None
    if use_tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    while time.monotonic() < stop_at:
        t0 = time.monotonic()
        raw = None
        sock = None
        try:
            raw = socket.create_connection(("127.0.0.1", port), timeout=3.0)
            sock = ctx.wrap_socket(raw, server_hostname="127.0.0.1") if use_tls else raw
            # Preface + SETTINGS + PING + HEADERS (stream 1)
            ping_data = b"ISURUS26"
            req_bytes = (
                H2_PREFACE
                + h2_pack_frame(H2_FRAME_SETTINGS, 0, 0, b"")
                + h2_pack_frame(H2_FRAME_PING, 0, 0, ping_data)
                + h2_pack_frame(H2_FRAME_HEADERS, H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM, 1, b"\x82\x86\x84")
            )
            sock.sendall(req_bytes)

            got_settings_ack = False
            got_ping_ack = False
            got_data = False
            while not (got_settings_ack and got_ping_ack and got_data):
                ftype, flags, sid, payload = h2_read_frame(sock)
                if ftype == H2_FRAME_SETTINGS and (flags & H2_FLAG_ACK):
                    got_settings_ack = True
                elif ftype == H2_FRAME_PING and (flags & H2_FLAG_ACK) and payload == ping_data:
                    got_ping_ack = True
                elif ftype == H2_FRAME_DATA and sid == 1 and b'"proto":"h2"' in payload:
                    got_data = True
            sock.sendall(h2_pack_frame(H2_FRAME_GOAWAY, 0, 0, b"\x00\x00\x00\x00\x00\x00\x00\x00"))
            local_lats.append((time.monotonic() - t0) * 1000.0)
        except Exception:
            local_errs += 1
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
            elif raw is not None:
                try:
                    raw.close()
                except Exception:
                    pass
    out_lats.extend(local_lats)
    out_errs.append(local_errs)


def run_phase(name: str, worker_fn, concurrency: int, duration_s: float, pid: int, sample_interval_s: float, max_rss_slope: float, max_fd_slope: float):
    sampler = ProcSampler(pid, sample_interval_s)
    sampler.start()
    lat_buckets = [[] for _ in range(concurrency)]
    err_buckets = [[] for _ in range(concurrency)]
    stop_at = time.monotonic() + duration_s
    t_start = time.monotonic()

    threads = [
        threading.Thread(target=worker_fn, args=(stop_at, lat_buckets[i], err_buckets[i]), daemon=True)
        for i in range(concurrency)
    ]
    for th in threads:
        th.start()
    for th in threads:
        th.join()

    elapsed = max(1e-6, time.monotonic() - t_start)
    sampler.stop()

    lats = sorted(x for b in lat_buckets for x in b)
    errs = sum(sum(b) for b in err_buckets)
    ok = len(lats)
    total = ok + errs
    return {
        "phase": name,
        "duration_s": round(elapsed, 3),
        "concurrency": concurrency,
        "ok": ok,
        "errors": errs,
        "error_rate": round(errs / total, 5) if total else 0.0,
        "rps": round(ok / elapsed, 2),
        "latency_ms": {
            "min": round(lats[0], 3) if lats else 0.0,
            "p50": round(percentile(lats, 50), 3),
            "p95": round(percentile(lats, 95), 3),
            "p99": round(percentile(lats, 99), 3),
            "max": round(lats[-1], 3) if lats else 0.0,
        },
        "resources": sampler.summarize(max_rss_slope, max_fd_slope),
    }


def compile_isurus_soak(repo: Path, build_dir: Path, with_tls: bool):
    out_bin = build_dir / ("soak_server_tls" if with_tls else "soak_server")
    cmd = [
        "cc",
        "-std=c99",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-pthread",
        "-I",
        str(repo / "runtime"),
        str(repo / "bench" / "soak" / "soak_server.c"),
        "-o",
        str(out_bin),
    ]
    if with_tls:
        cmd.insert(2, "-DISURUS_TLS_ENABLE_OPENSSL")
        cmd.extend(["-lssl", "-lcrypto"])
    subprocess.run(cmd, check=True)
    return out_bin


def compile_tls_client_probe(repo: Path, build_dir: Path):
    out_bin = build_dir / "tls_client_probe"
    cmd = [
        "cc",
        "-std=c99",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-pthread",
        "-DISURUS_TLS_ENABLE_OPENSSL",
        "-I",
        str(repo / "runtime"),
        str(repo / "bench" / "soak" / "tls_client_probe.c"),
        "-lssl",
        "-lcrypto",
        "-o",
        str(out_bin),
    ]
    subprocess.run(cmd, check=True)
    return out_bin


def main() -> int:
    ap = argparse.ArgumentParser(description="Linux load & soak harness for Isurus HTTP/1.1 chunked, HTTP/2 framing, and TLS")
    ap.add_argument("--target", choices=["isurus-c99", "c99", "rust", "go", "custom"], default="isurus-c99")
    ap.add_argument("--cmd", default=None, help="Custom server command with {port} placeholder (for --target custom)")
    ap.add_argument("--duration", type=float, default=3.0, help="Duration per phase in seconds (default: 3.0)")
    ap.add_argument("--concurrency", type=int, default=8, help="Concurrent workers per phase (default: 8)")
    ap.add_argument("--sample-interval", type=float, default=0.5, help="RSS/FD polling interval in seconds")
    ap.add_argument("--max-rss-slope", type=float, default=128.0, help="KiB/s slope threshold for leak flag")
    ap.add_argument("--max-fd-slope", type=float, default=0.5, help="fd/s slope threshold for leak flag")
    ap.add_argument("--tls", action="store_true", help="Also run OpenSSL TLS soak phase when available (isurus-c99)")
    ap.add_argument("--tls-probe-iters", type=int, default=60, help="Iterations for C99 ffi_tls client probe")
    ap.add_argument("--fail-on-leak", action="store_true", help="Exit non-zero if RSS or FD leak detected")
    ap.add_argument("--json-out", default=None, help="Write full JSON report to path")
    args = ap.parse_args()

    repo = find_repo_root()
    openssl_dev = detect_openssl_dev()
    report = {
        "target": args.target,
        "platform": sys.platform,
        "openssl_headers_present": openssl_dev,
        "go_available": shutil.which("go") is not None,
        "rustc_available": shutil.which("rustc") is not None,
        "phases": [],
        "checks": {},
    }

    with tempfile.TemporaryDirectory(prefix="isurus_soak_") as td:
        build_dir = Path(td)
        port = find_free_port()
        proc = None

        try:
            if args.target == "isurus-c99":
                srv_bin = compile_isurus_soak(repo, build_dir, with_tls=False)
                proc = subprocess.Popen(
                    [str(srv_bin), "--port", str(port)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                ready_line = proc.stdout.readline().strip()
                m = re.search(r"port=(\d+)", ready_line)
                if not m:
                    raise RuntimeError(f"soak_server did not emit READY line (got {ready_line!r})")
                port = int(m.group(1))

                report["checks"]["cl_te_smuggling_rejected_400"] = run_cl_te_smuggling_check(port, use_tls=False)
                report["phases"].append(
                    run_phase(
                        "http1_chunked_get",
                        lambda stop_at, lats, errs: worker_http1(port, stop_at, False, "/chunked", False, lats, errs),
                        args.concurrency,
                        args.duration,
                        proc.pid,
                        args.sample_interval,
                        args.max_rss_slope,
                        args.max_fd_slope,
                    )
                )
                report["phases"].append(
                    run_phase(
                        "http1_chunked_post_echo",
                        lambda stop_at, lats, errs: worker_http1(port, stop_at, False, "/echo-chunked", True, lats, errs),
                        args.concurrency,
                        args.duration,
                        proc.pid,
                        args.sample_interval,
                        args.max_rss_slope,
                        args.max_fd_slope,
                    )
                )
                report["phases"].append(
                    run_phase(
                        "http2_h2c_framing",
                        lambda stop_at, lats, errs: worker_h2c(port, stop_at, False, lats, errs),
                        args.concurrency,
                        args.duration,
                        proc.pid,
                        args.sample_interval,
                        args.max_rss_slope,
                        args.max_fd_slope,
                    )
                )
                proc.terminate()
                proc.wait(timeout=5)
                proc = None

                if args.tls:
                    if not openssl_dev:
                        report["checks"]["tls_phase"] = "skipped: /usr/include/openssl/ssl.h not found"
                    else:
                        tls_bin = compile_isurus_soak(repo, build_dir, with_tls=True)
                        cert, key = generate_self_signed_cert(build_dir)
                        tls_port = find_free_port()
                        proc = subprocess.Popen(
                            [str(tls_bin), "--port", str(tls_port), "--tls-cert", str(cert), "--tls-key", str(key)],
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            text=True,
                        )
                        ready_line = proc.stdout.readline().strip()
                        m = re.search(r"port=(\d+)", ready_line)
                        if not m:
                            raise RuntimeError(f"soak_server_tls did not emit READY line (got {ready_line!r})")
                        tls_port = int(m.group(1))
                        report["checks"]["tls_cl_te_smuggling_rejected_400"] = run_cl_te_smuggling_check(tls_port, use_tls=True)
                        report["phases"].append(
                            run_phase(
                                "tls_http1_chunked_get",
                                lambda stop_at, lats, errs: worker_http1(tls_port, stop_at, True, "/chunked", False, lats, errs),
                                args.concurrency,
                                args.duration,
                                proc.pid,
                                args.sample_interval,
                                args.max_rss_slope,
                                args.max_fd_slope,
                            )
                        )
                        report["phases"].append(
                            run_phase(
                                "tls_h2_framing",
                                lambda stop_at, lats, errs: worker_h2c(tls_port, stop_at, True, lats, errs),
                                args.concurrency,
                                args.duration,
                                proc.pid,
                                args.sample_interval,
                                args.max_rss_slope,
                                args.max_fd_slope,
                            )
                        )
                        probe_bin = compile_tls_client_probe(repo, build_dir)
                        probe_out = subprocess.check_output(
                            [str(probe_bin), "--port", str(tls_port), "--iters", str(args.tls_probe_iters), "--verify", "0"],
                            text=True,
                        ).strip()
                        report["checks"]["ffi_tls_client_probe"] = json.loads(probe_out)
                        proc.terminate()
                        proc.wait(timeout=5)
                        proc = None

            elif args.target == "c99":
                out_bin = build_dir / "c99_baseline"
                subprocess.run(["cc", "-std=c99", "-D_POSIX_C_SOURCE=200809L", "-O2", str(repo / "bench" / "http_baselines" / "c99_server.c"), "-o", str(out_bin)], check=True)
                proc = subprocess.Popen([str(out_bin), str(port)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                if not wait_for_port(port):
                    raise RuntimeError("c99 baseline did not start")
                report["phases"].append(
                    run_phase(
                        "c99_baseline_health",
                        lambda stop_at, lats, errs: worker_http1(port, stop_at, False, "/health", False, lats, errs),
                        args.concurrency,
                        args.duration,
                        proc.pid,
                        args.sample_interval,
                        args.max_rss_slope,
                        args.max_fd_slope,
                    )
                )

            elif args.target == "rust":
                if not shutil.which("rustc"):
                    report["skipped"] = "rustc not found"
                else:
                    out_bin = build_dir / "rust_baseline"
                    subprocess.run(["rustc", "-O", str(repo / "bench" / "http_baselines" / "rust_server.rs"), "-o", str(out_bin)], check=True)
                    proc = subprocess.Popen([str(out_bin), str(port)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    if not wait_for_port(port):
                        raise RuntimeError("rust baseline did not start")
                    report["phases"].append(
                        run_phase(
                            "rust_baseline_health",
                            lambda stop_at, lats, errs: worker_http1(port, stop_at, False, "/health", False, lats, errs),
                            args.concurrency,
                            args.duration,
                            proc.pid,
                            args.sample_interval,
                            args.max_rss_slope,
                            args.max_fd_slope,
                        )
                    )

            elif args.target == "go":
                if not shutil.which("go"):
                    report["skipped"] = "go not found"
                else:
                    out_bin = build_dir / "go_baseline"
                    subprocess.run(["go", "build", "-o", str(out_bin), str(repo / "bench" / "http_baselines" / "go_server.go")], check=True)
                    proc = subprocess.Popen([str(out_bin), str(port)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    if not wait_for_port(port):
                        raise RuntimeError("go baseline did not start")
                    report["phases"].append(
                        run_phase(
                            "go_baseline_health",
                            lambda stop_at, lats, errs: worker_http1(port, stop_at, False, "/health", False, lats, errs),
                            args.concurrency,
                            args.duration,
                            proc.pid,
                            args.sample_interval,
                            args.max_rss_slope,
                            args.max_fd_slope,
                        )
                    )

            elif args.target == "custom":
                if not args.cmd:
                    raise ValueError("--cmd is required for --target custom")
                cmd_str = args.cmd.format(port=port)
                proc = subprocess.Popen(cmd_str, shell=True, preexec_fn=os.setsid)
                if not wait_for_port(port):
                    raise RuntimeError(f"custom server did not bind port {port}")
                report["phases"].append(
                    run_phase(
                        "custom_health",
                        lambda stop_at, lats, errs: worker_http1(port, stop_at, False, "/health", False, lats, errs),
                        args.concurrency,
                        args.duration,
                        proc.pid,
                        args.sample_interval,
                        args.max_rss_slope,
                        args.max_fd_slope,
                    )
                )
        finally:
            if proc is not None and proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=3)
                except Exception:
                    try:
                        os.kill(proc.pid, signal.SIGKILL)
                    except OSError:
                        pass

    if args.json_out:
        Path(args.json_out).parent.mkdir(parents=True, exist_ok=True)
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)

    print(f"target={report['target']} openssl_headers={report['openssl_headers_present']} rustc={report['rustc_available']} go={report['go_available']}")
    if "skipped" in report:
        print(f"SKIPPED: {report['skipped']}")
        return 0
    for k, v in report["checks"].items():
        print(f"check {k}: {v}")
    print(f"{'phase':26s} {'ok':>7s} {'err':>5s} {'rps':>9s} {'p50':>7s} {'p95':>7s} {'p99':>7s} {'rss_s':>7s} {'rss_e':>7s} {'rss_sl':>8s} {'fd_s':>5s} {'fd_e':>5s} {'fd_sl':>6s}")
    leak_found = False
    for p in report["phases"]:
        l = p["latency_ms"]
        r = p["resources"]
        leak_found = leak_found or r["rss_leak_detected"] or r["fd_leak_detected"]
        print(
            f"{p['phase']:26s} {p['ok']:7d} {p['errors']:5d} {p['rps']:9.1f} "
            f"{l['p50']:7.2f} {l['p95']:7.2f} {l['p99']:7.2f} "
            f"{str(r['rss_kib_start']):>7s} {str(r['rss_kib_end']):>7s} {r['rss_slope_kib_per_s']:8.2f} "
            f"{str(r['fd_start']):>5s} {str(r['fd_end']):>5s} {r['fd_slope_per_s']:6.2f}"
        )
    if args.fail_on_leak and leak_found:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
