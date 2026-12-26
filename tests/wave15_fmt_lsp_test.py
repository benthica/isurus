#!/usr/bin/env python3
"""Integration test for Wave 15 fmt idempotency and LSP completion/hover."""

import json
import os
import shutil
import subprocess
import sys
import tempfile


def send_msg(proc, payload):
    body = json.dumps(payload).encode("utf-8")
    header = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
    proc.stdin.write(header + body)
    proc.stdin.flush()


def recv_msg(proc):
    content_length = None
    while True:
        line = proc.stdout.readline()
        if not line:
            raise EOFError("Unexpected EOF from isurus lsp stdout")
        text = line.decode("ascii", errors="replace").strip()
        if text == "":
            break
        if text.lower().startswith("content-length:"):
            content_length = int(text.split(":", 1)[1].strip())
    if content_length is None:
        raise ValueError("Missing Content-Length header")
    body = proc.stdout.read(content_length)
    return json.loads(body.decode("utf-8"))


def check_fmt_idempotent(binary, repo_root, rel_paths):
    with tempfile.TemporaryDirectory(prefix="isurus_w15_fmt_") as tmpdir:
        for rel in rel_paths:
            src_path = os.path.join(repo_root, rel)
            assert os.path.exists(src_path), f"missing test file: {src_path}"
            dst_path = os.path.join(tmpdir, os.path.basename(rel))
            shutil.copy2(src_path, dst_path)

            # First format pass
            r1 = subprocess.run(
                [binary, "fmt", dst_path],
                capture_output=True,
                text=True,
                timeout=30,
            )
            assert r1.returncode == 0, (
                f"fmt pass 1 failed on {rel}: stdout={r1.stdout!r} stderr={r1.stderr!r}"
            )
            with open(dst_path, "r", encoding="utf-8") as f:
                once = f.read()

            # Second format pass must succeed and be identical (idempotent)
            r2 = subprocess.run(
                [binary, "fmt", dst_path],
                capture_output=True,
                text=True,
                timeout=30,
            )
            assert r2.returncode == 0, (
                f"fmt pass 2 failed on {rel}: stdout={r2.stdout!r} stderr={r2.stderr!r}"
            )
            with open(dst_path, "r", encoding="utf-8") as f:
                twice = f.read()
            assert twice == once, f"fmt not idempotent on {rel}"

            # --check must pass with exit code 0 on the formatted file
            rc = subprocess.run(
                [binary, "fmt", "--check", dst_path],
                capture_output=True,
                text=True,
                timeout=30,
            )
            assert rc.returncode == 0, (
                f"fmt --check failed on formatted {rel}: stdout={rc.stdout!r} stderr={rc.stderr!r}"
            )


def check_lsp_wave15(binary):
    proc = subprocess.Popen(
        [binary, "lsp"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        send_msg(proc, {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"capabilities": {}},
        })
        init_resp = recv_msg(proc)
        assert init_resp.get("id") == 1, init_resp

        uri = "file:///tmp/wave15_lsp_demo.isr"
        src = (
            "mod wave15_lsp_demo\n"
            "async fn work() -> i64 {\n"
            "    let bt = backtrace_capture()\n"
            "    let tok = cancel_token_new()\n"
            "    let kp = pqc_mldsa_keygen()\n"
            "    return tok\n"
            "}\n"
        )
        send_msg(proc, {
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {
                "textDocument": {
                    "uri": uri,
                    "languageId": "isurus",
                    "version": 1,
                    "text": src,
                }
            },
        })
        diag_notif = recv_msg(proc)
        assert diag_notif.get("method") == "textDocument/publishDiagnostics", diag_notif

        # Query full completion list at start of line 2 (empty prefix) to verify all entries
        send_msg(proc, {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "textDocument/completion",
            "params": {
                "textDocument": {"uri": uri},
                "position": {"line": 2, "character": 0},
            },
        })
        comp_resp = recv_msg(proc)
        assert comp_resp.get("id") == 2, comp_resp
        labels = {item["label"] for item in comp_resp["result"]}
        for expected in (
            "dyn",
            "async",
            "spawn",
            "await",
            "Task",
            "iter",
            "backtrace_capture",
            "backtrace_depth",
            "cancel_token_new",
            "cancel_token_cancel",
            "cancel_token_is_cancelled",
            "async_timeout_task",
            "async_race_2",
            "async_chan_new",
            "pqc_mldsa_keygen",
            "pqc_mlkem_keygen",
            "pqc_xwing_keygen",
            "http_server_bind",
        ):
            assert expected in labels, f"missing completion {expected!r}"

        # Hover checks for async, backtrace_capture, cancel_token_new, pqc_mldsa_keygen
        hover_cases = [
            (1, 2, "async"),
            (2, 15, "backtrace_capture"),
            (3, 16, "cancel_token_new"),
            (4, 15, "pqc_mldsa_keygen"),
        ]
        req_id = 10
        for line, col, needle in hover_cases:
            send_msg(proc, {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "textDocument/hover",
                "params": {
                    "textDocument": {"uri": uri},
                    "position": {"line": line, "character": col},
                },
            })
            resp = recv_msg(proc)
            assert resp.get("id") == req_id, resp
            result = resp.get("result")
            assert result is not None, f"null hover for {needle} at {line}:{col}"
            value = result["contents"]["value"]
            assert needle in value, f"expected {needle!r} in hover {value!r}"
            req_id += 1

        # Shutdown cleanly
        send_msg(proc, {"jsonrpc": "2.0", "id": req_id, "method": "shutdown", "params": None})
        shut = recv_msg(proc)
        assert shut.get("id") == req_id and shut.get("result") is None, shut
        send_msg(proc, {"jsonrpc": "2.0", "method": "exit", "params": None})
        proc.wait(timeout=5)
        assert proc.returncode == 0, f"unexpected LSP exit code: {proc.returncode}"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def main():
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    binary = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        repo_root, "target", "debug", "isurus"
    )
    assert os.path.exists(binary), f"isurus binary not found: {binary}"

    fmt_files = [
        "tests/async_spawn_await_test.isr",
        "tests/capturing_closures_test.isr",
        "tests/pattern_matching_v2_test.isr",
        "tests/pqc_real_fips_test.isr",
    ]
    check_fmt_idempotent(binary, repo_root, fmt_files)
    check_lsp_wave15(binary)
    print("PASS: wave15_fmt_lsp_test.py")
    print(f"  fmt idempotent: {fmt_files}")
    print("  lsp completion + hover: async, backtrace_capture, cancel_token_new, pqc_mldsa_keygen (+ full Wave 14/15 set)")


if __name__ == "__main__":
    main()
