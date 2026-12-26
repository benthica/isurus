#!/usr/bin/env python3
"""
Wave 14 Reproducible Benchmark Suite (benthica/isurus).

Runs REAL local benchmarks on this host (no fabricated numbers):
  1. Isurus C99 work-stealing async runtime (runtime/isurus_async_runtime.h)
     task throughput & spawn+await latency percentiles across 1, 2, 4 workers.
  2. Isurus C99 live HTTP/1.1 loopback (isurus_http_client_live.h client ->
     isurus_async_runtime.h non-blocking TCP server).
  3. Head-to-head HTTP/1.1 loopback server comparison using an identical
     Python loopback load client across all installed runtimes:
       - Isurus C99 Async Runtime Server (isurus_async_runtime.h)
       - Node.js http.createServer (if `node` is installed)
       - Python asyncio raw TCP HTTP/1.1 server
       - Python http.server.ThreadingHTTPServer
       - (Go net/http if `go` is installed)

Writes raw JSON to bench/wave14_bench_results.json (optional) and
formatted report to bench/WAVE14_BENCHMARK.md.
"""

from __future__ import annotations

import concurrent.futures
import datetime
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BENCH_DIR = ROOT / "bench"
C_SRC = BENCH_DIR / "wave14_isurus_bench.c"
REPORT_MD = BENCH_DIR / "WAVE14_BENCHMARK.md"

REQ_KA = (
    b"GET /health HTTP/1.1\r\n"
    b"Host: 127.0.0.1\r\n"
    b"Connection: keep-alive\r\n"
    b"\r\n"
)
REQ_CLOSE = (
    b"GET /health HTTP/1.1\r\n"
    b"Host: 127.0.0.1\r\n"
    b"Connection: close\r\n"
    b"\r\n"
)


def cmd_version(cmd: list[str]) -> str | None:
    if shutil.which(cmd[0]) is None:
        return None
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.STDOUT, text=True, timeout=5)
        return out.strip().splitlines()[0] if out.strip() else "unknown"
    except Exception:
        return None


def cpu_model() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.lower().startswith("model name"):
                return line.split(":", 1)[1].strip()
    except Exception:
        pass
    return platform.processor() or "unknown"


def mem_total_gib() -> str:
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("MemTotal:"):
                kb = int(line.split()[1])
                return f"{kb / (1024 * 1024):.1f} GiB"
    except Exception:
        pass
    return "unknown"


def wait_ready_port(proc: subprocess.Popen[str], timeout_s: float = 5.0) -> int:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"server exited early (rc={proc.returncode}): {err}")
        assert proc.stdout is not None
        line = proc.stdout.readline()
        if line.startswith("READY "):
            return int(line.split()[1])
    raise RuntimeError("timed out waiting for server READY line")


def read_http_response(sock: socket.socket, buf: bytearray) -> tuple[int, bytearray]:
    """Read one complete HTTP/1.1 response with Content-Length."""
    while True:
        sep = buf.find(b"\r\n\r\n")
        if sep != -1:
            header = bytes(buf[:sep]).decode("latin-1", errors="ignore")
            cl = 0
            for line in header.split("\r\n")[1:]:
                if line.lower().startswith("content-length:"):
                    cl = int(line.split(":", 1)[1].strip())
                    break
            total = sep + 4 + cl
            if len(buf) >= total:
                status = int(header.split("\r\n", 1)[0].split()[1])
                del buf[:total]
                return status, buf
        chunk = sock.recv(4096)
        if not chunk:
            raise RuntimeError("unexpected EOF reading HTTP response")
        buf.extend(chunk)


def bench_conn_close(port: int, total_reqs: int = 500, warmup: int = 40) -> dict:
    for _ in range(warmup):
        with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s.sendall(REQ_CLOSE)
            data = b""
            while True:
                c = s.recv(4096)
                if not c:
                    break
                data += c

    lats_us: list[float] = []
    ok = 0
    fail = 0
    t0 = time.perf_counter()
    for _ in range(total_reqs):
        s0 = time.perf_counter()
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                s.sendall(REQ_CLOSE)
                buf = bytearray()
                st, _ = read_http_response(s, buf)
                if st == 200:
                    ok += 1
                else:
                    fail += 1
        except Exception:
            fail += 1
        lats_us.append((time.perf_counter() - s0) * 1e6)
    elapsed = time.perf_counter() - t0
    lats_us.sort()
    return {
        "mode": "conn_close_1c",
        "requests": total_reqs,
        "ok": ok,
        "fail": fail,
        "elapsed_ms": round(elapsed * 1000.0, 2),
        "req_per_sec": round(ok / elapsed, 1) if elapsed > 0 else 0.0,
        "p50_us": round(lats_us[int((len(lats_us) - 1) * 0.50)], 1) if lats_us else 0.0,
        "p95_us": round(lats_us[int((len(lats_us) - 1) * 0.95)], 1) if lats_us else 0.0,
        "p99_us": round(lats_us[int((len(lats_us) - 1) * 0.99)], 1) if lats_us else 0.0,
    }


def _ka_worker(port: int, count: int) -> tuple[int, int, list[float]]:
    ok = 0
    fail = 0
    lats: list[float] = []
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        buf = bytearray()
        for _ in range(count):
            s0 = time.perf_counter()
            try:
                s.sendall(REQ_KA)
                st, buf = read_http_response(s, buf)
                if st == 200:
                    ok += 1
                else:
                    fail += 1
            except Exception:
                fail += 1
                break
            lats.append((time.perf_counter() - s0) * 1e6)
    return ok, fail, lats


def bench_keepalive(port: int, total_reqs: int = 2000, concurrency: int = 4, warmup: int = 100) -> dict:
    # Warmup
    _ka_worker(port, warmup)
    per_worker = total_reqs // concurrency
    actual_total = per_worker * concurrency
    all_lats: list[float] = []
    ok = 0
    fail = 0
    t0 = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as ex:
        futs = [ex.submit(_ka_worker, port, per_worker) for _ in range(concurrency)]
        for f in futs:
            wok, wfail, wlats = f.result()
            ok += wok
            fail += wfail
            all_lats.extend(wlats)
    elapsed = time.perf_counter() - t0
    all_lats.sort()
    return {
        "mode": f"keepalive_{concurrency}c",
        "requests": actual_total,
        "ok": ok,
        "fail": fail,
        "elapsed_ms": round(elapsed * 1000.0, 2),
        "req_per_sec": round(ok / elapsed, 1) if elapsed > 0 else 0.0,
        "p50_us": round(all_lats[int((len(all_lats) - 1) * 0.50)], 1) if all_lats else 0.0,
        "p95_us": round(all_lats[int((len(all_lats) - 1) * 0.95)], 1) if all_lats else 0.0,
        "p99_us": round(all_lats[int((len(all_lats) - 1) * 0.99)], 1) if all_lats else 0.0,
    }


def write_python_asyncio_server(path: Path) -> None:
    path.write_text(
        textwrap.dedent(
            """\
            import asyncio

            RESP_KA = (
                b"HTTP/1.1 200 OK\\r\\n"
                b"Content-Type: application/json\\r\\n"
                b"Content-Length: 41\\r\\n"
                b"Connection: keep-alive\\r\\n"
                b"\\r\\n"
                b'{"status":"ok","engine":"python-asyncio"}'
            )
            RESP_CLOSE = (
                b"HTTP/1.1 200 OK\\r\\n"
                b"Content-Type: application/json\\r\\n"
                b"Content-Length: 41\\r\\n"
                b"Connection: close\\r\\n"
                b"\\r\\n"
                b'{"status":"ok","engine":"python-asyncio"}'
            )

            async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
                try:
                    while True:
                        hdr = await reader.readuntil(b"\\r\\n\\r\\n")
                        close = b"connection: close" in hdr.lower()
                        writer.write(RESP_CLOSE if close else RESP_KA)
                        await writer.drain()
                        if close:
                            break
                except Exception:
                    pass
                finally:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except Exception:
                        pass

            async def main():
                srv = await asyncio.start_server(handle, "127.0.0.1", 0, backlog=512)
                port = srv.sockets[0].getsockname()[1]
                print(f"READY {port}", flush=True)
                async with srv:
                    await srv.serve_forever()

            asyncio.run(main())
            """
        ),
        encoding="utf-8",
    )


def write_python_http_server(path: Path) -> None:
    path.write_text(
        textwrap.dedent(
            """\
            import http.server

            BODY = b'{"status":"ok","engine":"py-http-server"}'

            class Handler(http.server.BaseHTTPRequestHandler):
                protocol_version = "HTTP/1.1"
                def log_message(self, fmt, *args):
                    pass
                def do_GET(self):
                    close = self.headers.get("Connection", "").lower() == "close"
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(BODY)))
                    self.send_header("Connection", "close" if close else "keep-alive")
                    self.end_headers()
                    self.wfile.write(BODY)
                    if close:
                        self.close_connection = True

            srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            port = srv.server_address[1]
            print(f"READY {port}", flush=True)
            srv.serve_forever()
            """
        ),
        encoding="utf-8",
    )


def write_node_server(path: Path) -> None:
    path.write_text(
        textwrap.dedent(
            """\
            const http = require("http");
            const body = Buffer.from('{"status":"ok","engine":"node-http"}');
            const server = http.createServer((req, res) => {
              const close = (req.headers["connection"] || "").toLowerCase() === "close";
              res.writeHead(200, {
                "Content-Type": "application/json",
                "Content-Length": body.length,
                "Connection": close ? "close" : "keep-alive",
              });
              res.end(body);
            });
            server.listen(0, "127.0.0.1", () => {
              console.log("READY " + server.address().port);
            });
            """
        ),
        encoding="utf-8",
    )


def run_server_suite(name: str, cmd: list[str], ka_reqs: int = 2000, close_reqs: int = 500) -> dict:
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    try:
        port = wait_ready_port(proc)
        ka_1 = bench_keepalive(port, total_reqs=ka_reqs, concurrency=1, warmup=80)
        ka_4 = bench_keepalive(port, total_reqs=ka_reqs, concurrency=4, warmup=80)
        close_res = bench_conn_close(port, total_reqs=close_reqs, warmup=30)
        return {
            "server": name,
            "keepalive_1c": ka_1,
            "keepalive_4c": ka_4,
            "conn_close_1c": close_res,
        }
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


def format_report(data: dict) -> str:
    env = data["env"]
    lines: list[str] = [
        "# Wave 14 Benchmark Report — Isurus Async Runtime & Live HTTP/1.1 Loopback",
        "",
        f"- **Generated (UTC)**: `{data['timestamp_utc']}`",
        f"- **Git Commit**: `{env['git_commit']}`",
        f"- **CPU**: `{env['cpu_model']}` ({env['cpu_count']} vCPUs)",
        f"- **Memory**: `{env['mem_total']}`",
        f"- **OS / Kernel**: `{env['os']}`",
        f"- **C Compiler**: `{env['cc_version']}` (`-std=c99 -O2 -Wall -Wextra -Werror -pthread`, zero `-lm`)",
        f"- **Python**: `{env['python_version']}`",
        f"- **Node.js**: `{env['node_version'] or 'not installed'}`",
        f"- **Go**: `{env['go_version'] or 'not installed'}`",
        "",
        "> All numbers below are real measured results collected on this VM by running `python3 bench/wave14_server_bench.py`.",
        "",
        "## 1. Isurus C99 Work-Stealing Async Runtime (`runtime/isurus_async_runtime.h`)",
        "",
        "| Backend | Workers | Tasks | Completed | Steals | Elapsed (ms) | Throughput (tasks/s) | p50 (µs) | p95 (µs) | p99 (µs) | max (µs) |",
        "|---------|--------:|------:|----------:|-------:|-------------:|---------------------:|---------:|---------:|---------:|---------:|",
    ]
    for r in data["async_tasks"]:
        lines.append(
            f"| `{r['backend']}` | {r['workers']} | {r['tasks']} | {r['completed']} | {r['steals']} | "
            f"{r['elapsed_ms']:.3f} | {r['tasks_per_sec']:,.1f} | {r['p50_us']} | {r['p95_us']} | "
            f"{r['p99_us']} | {r['max_us']} |"
        )

    c99_cli = data["c99_http_client_live"]
    lines.extend([
        "",
        "## 2. Isurus C99 Live HTTP/1.1 Loopback (`isurus_http_client_live.h` → `isurus_async_runtime.h`)",
        "",
        "Connection-per-request loopback (`Connection: close`, zero keep-alive pooling):",
        "",
        "| Requests | OK | Fail | Elapsed (ms) | Req/sec | p50 (µs) | p95 (µs) | p99 (µs) | max (µs) |",
        "|---------:|---:|-----:|-------------:|--------:|---------:|---------:|---------:|---------:|",
        f"| {c99_cli['requests']} | {c99_cli['ok']} | {c99_cli['fail']} | {c99_cli['elapsed_ms']:.2f} | "
        f"{c99_cli['req_per_sec']:,.1f} | {c99_cli['p50_us']} | {c99_cli['p95_us']} | "
        f"{c99_cli['p99_us']} | {c99_cli['max_us']} |",
        "",
        "## 3. Head-to-Head HTTP/1.1 Loopback Server Comparison",
        "",
        "All servers benchmarked against the **exact same Python loopback client** on `127.0.0.1` (`GET /health`).",
        "",
        "### Keep-Alive (1 concurrent client, 2,000 requests)",
        "",
        "| Server | Req/sec | Elapsed (ms) | OK/Total | p50 (µs) | p95 (µs) | p99 (µs) |",
        "|--------|--------:|-------------:|---------:|---------:|---------:|---------:|",
    ])
    for s in data["http_servers"]:
        r = s["keepalive_1c"]
        lines.append(
            f"| `{s['server']}` | {r['req_per_sec']:,.1f} | {r['elapsed_ms']:.2f} | {r['ok']}/{r['requests']} | "
            f"{r['p50_us']:.1f} | {r['p95_us']:.1f} | {r['p99_us']:.1f} |"
        )

    lines.extend([
        "",
        "### Keep-Alive (4 concurrent clients, 2,000 requests)",
        "",
        "| Server | Req/sec | Elapsed (ms) | OK/Total | p50 (µs) | p95 (µs) | p99 (µs) |",
        "|--------|--------:|-------------:|---------:|---------:|---------:|---------:|",
    ])
    for s in data["http_servers"]:
        r = s["keepalive_4c"]
        lines.append(
            f"| `{s['server']}` | {r['req_per_sec']:,.1f} | {r['elapsed_ms']:.2f} | {r['ok']}/{r['requests']} | "
            f"{r['p50_us']:.1f} | {r['p95_us']:.1f} | {r['p99_us']:.1f} |"
        )

    lines.extend([
        "",
        "### Connection-Close (1 concurrent client, 500 requests)",
        "",
        "| Server | Req/sec | Elapsed (ms) | OK/Total | p50 (µs) | p95 (µs) | p99 (µs) |",
        "|--------|--------:|-------------:|---------:|---------:|---------:|---------:|",
    ])
    for s in data["http_servers"]:
        r = s["conn_close_1c"]
        lines.append(
            f"| `{s['server']}` | {r['req_per_sec']:,.1f} | {r['elapsed_ms']:.2f} | {r['ok']}/{r['requests']} | "
            f"{r['p50_us']:.1f} | {r['p95_us']:.1f} | {r['p99_us']:.1f} |"
        )

    lines.extend([
        "",
        "## Reproducing",
        "",
        "```bash",
        "python3 bench/wave14_server_bench.py",
        "```",
        "",
    ])
    return "\n".join(lines)


def main() -> int:
    git_commit = cmd_version(["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"]) or "unknown"
    env = {
        "git_commit": git_commit,
        "cpu_model": cpu_model(),
        "cpu_count": os.cpu_count() or 1,
        "mem_total": mem_total_gib(),
        "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "cc_version": cmd_version(["cc", "--version"]) or "missing",
        "python_version": cmd_version([sys.executable, "--version"]) or platform.python_version(),
        "node_version": cmd_version(["node", "--version"]),
        "go_version": cmd_version(["go", "version"]),
    }

    with tempfile.TemporaryDirectory(prefix="wave14_bench_") as tmp:
        tdir = Path(tmp)
        c_bin = tdir / "wave14_isurus_bench"
        compile_cmd = [
            "cc",
            "-std=c99",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-pthread",
            f"-I{ROOT / 'runtime'}",
            str(C_SRC),
            "-o",
            str(c_bin),
        ]
        print("[1/4] Compiling C99 benchmark harness:", " ".join(compile_cmd), flush=True)
        subprocess.check_call(compile_cmd)

        print("[2/4] Running async runtime task benchmarks...", flush=True)
        async_results = []
        for w in (1, 2, 4):
            out = subprocess.check_output([str(c_bin), "tasks", str(w), "20000"], text=True)
            row = json.loads(out.strip())
            async_results.append(row)
            print(f"  workers={w}: {row['tasks_per_sec']:,.1f} tasks/s (p50={row['p50_us']}us, p99={row['p99_us']}us, steals={row['steals']})", flush=True)

        print("[3/4] Running C99-to-C99 live HTTP/1.1 loopback benchmark...", flush=True)
        srv = subprocess.Popen(
            [str(c_bin), "http-serve", "0", "2"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        try:
            port = wait_ready_port(srv)
            cli_out = subprocess.check_output([str(c_bin), "http-bench", str(port), "1000", "50"], text=True)
            c99_cli = json.loads(cli_out.strip())
            print(f"  c99_http_client_live: {c99_cli['req_per_sec']:,.1f} req/s (p50={c99_cli['p50_us']}us, p99={c99_cli['p99_us']}us)", flush=True)
        finally:
            srv.terminate()
            srv.wait(timeout=3)

        print("[4/4] Running head-to-head HTTP/1.1 loopback server comparison...", flush=True)
        servers: list[tuple[str, list[str]]] = [
            ("isurus-c99-async (2w)", [str(c_bin), "http-serve", "0", "2"]),
        ]
        if env["node_version"]:
            node_srv = tdir / "node_server.js"
            write_node_server(node_srv)
            servers.append(("node-http", ["node", str(node_srv)]))

        py_aio = tdir / "py_asyncio_server.py"
        write_python_asyncio_server(py_aio)
        servers.append(("python-asyncio", [sys.executable, str(py_aio)]))

        py_http = tdir / "py_http_server.py"
        write_python_http_server(py_http)
        servers.append(("python-http.server", [sys.executable, str(py_http)]))

        http_results = []
        for sname, scmd in servers:
            res = run_server_suite(sname, scmd, ka_reqs=2000, close_reqs=500)
            http_results.append(res)
            print(
                f"  {sname}: KA-1c={res['keepalive_1c']['req_per_sec']:,.1f} rps, "
                f"KA-4c={res['keepalive_4c']['req_per_sec']:,.1f} rps, "
                f"Close-1c={res['conn_close_1c']['req_per_sec']:,.1f} rps",
                flush=True,
            )

    payload = {
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "env": env,
        "async_tasks": async_results,
        "c99_http_client_live": c99_cli,
        "http_servers": http_results,
    }
    REPORT_MD.write_text(format_report(payload), encoding="utf-8")
    print(f"Wrote {REPORT_MD}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
