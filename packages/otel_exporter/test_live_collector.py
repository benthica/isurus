#!/usr/bin/env python3
"""Self-contained live loopback E2E test for packages/otel_exporter.

Spins up a real local Python http.server OTLP/HTTP JSON collector on
127.0.0.1:0, compiles and runs a small .isr driver that calls
`export_batch_http` against that live endpoint, and asserts the collector
receives a valid HTTP POST /v1/traces payload matching the OTLP JSON schema.
"""

from __future__ import annotations

import http.server
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading


def find_isurus_bin(pkg_dir: Path) -> str:
    env_bin = os.environ.get("ISURUS_BIN")
    if env_bin:
        return env_bin
    which_bin = shutil.which("isurus")
    if which_bin:
        return which_bin
    repo_root = pkg_dir.parent.parent
    for rel in ("target/release/isurus", "target/debug/isurus"):
        candidate = repo_root / rel
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    raise FileNotFoundError(
        "Could not find `isurus` binary; set ISURUS_BIN or build with cargo."
    )


def make_collector_handler(received: list[dict]):
    class OtlpCollectorHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            content_len = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(content_len) if content_len > 0 else b""
            received.append(
                {
                    "method": self.command,
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "raw_body": raw_body.decode("utf-8", errors="replace"),
                }
            )
            resp = b'{"partialSuccess":{}}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

    return OtlpCollectorHandler


def build_driver_source(endpoint: str) -> str:
    return f"""mod main

import lib

fn main() -> i64
    uses [IO, Net.Http]
{{
    let cfg = default_config("isurus-e2e-svc", "{endpoint}", 8)
    let b0 = new_batch(cfg)
    let s1 = with_attr(
        with_attr(
            make_span(
                "4bf92f3577b34da6a3ce929d0e0e4736",
                "1111111111111111",
                "",
                "GET /healthz",
                2,
                1700000000000000000,
                1700000000005000000,
                1,
                "ok"
            ),
            "http.method",
            "GET"
        ),
        "env",
        "loopback"
    )
    let s2 = with_attr(
        make_span(
            "4bf92f3577b34da6a3ce929d0e0e4736",
            "2222222222222222",
            "1111111111111111",
            "db.query",
            3,
            1700000000001000000,
            1700000000004000000,
            1,
            ""
        ),
        "db.system",
        "sqlite"
    )
    let r1 = enqueue_span(b0, s1)
    let r2 = enqueue_span(r1.batch, s2)
    if !r1.ok || !r2.ok {{
        print("ENQUEUE_FAILED")
        return 1
    }}
    let res = export_batch_http(r2.batch)
    if !res.ok || res.exported_count != 2 {{
        print(str_concat("EXPORT_FAILED:", res.err))
        return 2
    }}
    print("EXPORT_OK")
    return 0
}}
"""


def main() -> int:
    pkg_dir = Path(__file__).resolve().parent
    isurus_bin = find_isurus_bin(pkg_dir)

    received: list[dict] = []
    server = http.server.HTTPServer(("127.0.0.1", 0), make_collector_handler(received))
    host, port = server.server_address
    endpoint = f"http://{host}:{port}/v1/traces"

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with tempfile.TemporaryDirectory(prefix="isurus_otel_e2e_") as tmp_dir:
            tmp_path = Path(tmp_dir)
            shutil.copy2(pkg_dir / "lib.isr", tmp_path / "lib.isr")
            driver_path = tmp_path / "driver.isr"
            driver_path.write_text(build_driver_source(endpoint), encoding="utf-8")

            proc = subprocess.run(
                [isurus_bin, "run", str(driver_path)],
                cwd=str(tmp_path),
                capture_output=True,
                text=True,
                timeout=60,
            )
            if proc.returncode != 0:
                print(f"FAIL: isurus run exited {proc.returncode}", file=sys.stderr)
                if proc.stdout:
                    print(f"stdout:\n{proc.stdout}", file=sys.stderr)
                if proc.stderr:
                    print(f"stderr:\n{proc.stderr}", file=sys.stderr)
                return 1
            if "EXPORT_OK" not in proc.stdout:
                print(f"FAIL: unexpected driver stdout: {proc.stdout!r}", file=sys.stderr)
                return 1
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    assert len(received) == 1, f"expected 1 HTTP request, got {len(received)}"
    req = received[0]
    assert req["method"] == "POST", f"expected POST, got {req['method']!r}"
    assert req["path"] == "/v1/traces", f"expected /v1/traces, got {req['path']!r}"

    payload = json.loads(req["raw_body"])
    resource_spans = payload.get("resourceSpans")
    assert isinstance(resource_spans, list) and len(resource_spans) >= 1, (
        f"missing resourceSpans: {payload}"
    )

    res_attrs = {
        a["key"]: a["value"].get("stringValue")
        for a in resource_spans[0]["resource"]["attributes"]
    }
    assert res_attrs.get("service.name") == "isurus-e2e-svc", (
        f"unexpected service.name: {res_attrs}"
    )

    scope_spans = resource_spans[0].get("scopeSpans")
    assert isinstance(scope_spans, list) and len(scope_spans) >= 1, (
        f"missing scopeSpans: {resource_spans[0]}"
    )

    spans = scope_spans[0].get("spans")
    assert isinstance(spans, list) and len(spans) == 2, f"expected 2 spans, got {spans}"
    assert spans[0]["traceId"] == "4bf92f3577b34da6a3ce929d0e0e4736"
    assert spans[0]["spanId"] == "1111111111111111"
    assert spans[0]["name"] == "GET /healthz"
    assert spans[1]["spanId"] == "2222222222222222"
    assert spans[1]["parentSpanId"] == "1111111111111111"
    assert spans[1]["name"] == "db.query"

    print(
        f"PASS: live OTLP collector received {req['method']} {req['path']} "
        f"with {len(spans)} spans ({len(req['raw_body'])} bytes) for service "
        f"{res_attrs['service.name']!r}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
