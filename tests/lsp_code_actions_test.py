#!/usr/bin/env python3
"""Integration test for Isurus LSP codeAction and inlayHint over stdio JSON-RPC."""

import json
import os
import subprocess
import sys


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


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "target",
        "debug",
        "isurus",
    )
    if not os.path.exists(binary):
        raise FileNotFoundError(f"isurus binary not found: {binary}")

    proc = subprocess.Popen(
        [binary, "lsp"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        # 1. initialize
        send_msg(proc, {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"capabilities": {}},
        })
        init_resp = recv_msg(proc)
        assert init_resp.get("id") == 1, init_resp
        caps = init_resp["result"]["capabilities"]
        assert caps.get("codeActionProvider") is True, f"codeActionProvider missing: {caps}"
        assert caps.get("inlayHintProvider") is True, f"inlayHintProvider missing: {caps}"

        # 2. textDocument/didOpen
        uri = "file:///tmp/lsp_code_actions_demo.isr"
        src = (
            "mod demo\n"
            "pub fn greet() -> unit {\n"
            "    let count = 42\n"
            "    let label = \"hello\"\n"
            "    let flag = true\n"
            "    let nums = [1, 2, 3]\n"
            "    println(label)\n"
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

        # 3. textDocument/codeAction (both missing capability and unused variable)
        send_msg(proc, {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "textDocument/codeAction",
            "params": {
                "textDocument": {"uri": uri},
                "range": {
                    "start": {"line": 0, "character": 0},
                    "end": {"line": 7, "character": 0},
                },
                "context": {
                    "diagnostics": [
                        {
                            "range": {
                                "start": {"line": 2, "character": 8},
                                "end": {"line": 2, "character": 13},
                            },
                            "severity": 2,
                            "code": "W_UNUSED",
                            "message": "unused variable 'count'",
                        },
                        {
                            "range": {
                                "start": {"line": 6, "character": 4},
                                "end": {"line": 6, "character": 11},
                            },
                            "severity": 1,
                            "code": "E204_MISSING_CAPABILITY",
                            "message": "call to 'println' requires capability 'IO'",
                        },
                    ]
                },
            },
        })
        ca_resp = recv_msg(proc)
        assert ca_resp.get("id") == 2, ca_resp
        actions = ca_resp.get("result")
        assert isinstance(actions, list) and len(actions) >= 2, ca_resp
        titles = [a["title"] for a in actions]
        assert "Add uses [IO] to function" in titles, titles
        assert "Prefix with underscore (_count)" in titles, titles

        # Verify WorkspaceEdit structure
        io_action = next(a for a in actions if a["title"] == "Add uses [IO] to function")
        changes = io_action["edit"]["changes"][uri]
        assert len(changes) == 1 and "uses [IO]" in changes[0]["newText"], io_action

        # 4. textDocument/inlayHint
        send_msg(proc, {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "textDocument/inlayHint",
            "params": {
                "textDocument": {"uri": uri},
                "range": {
                    "start": {"line": 0, "character": 0},
                    "end": {"line": 7, "character": 0},
                },
            },
        })
        ih_resp = recv_msg(proc)
        assert ih_resp.get("id") == 3, ih_resp
        hints = ih_resp.get("result")
        assert isinstance(hints, list) and len(hints) >= 4, ih_resp
        labels = [h["label"] for h in hints]
        for expected in (": i64", ": str", ": bool", ": vec[i64]"):
            assert expected in labels, f"Missing {expected} in {labels}"

        # 5. shutdown + exit
        send_msg(proc, {"jsonrpc": "2.0", "id": 4, "method": "shutdown", "params": None})
        shut_resp = recv_msg(proc)
        assert shut_resp.get("id") == 4 and shut_resp.get("result") is None, shut_resp
        send_msg(proc, {"jsonrpc": "2.0", "method": "exit", "params": None})
        proc.wait(timeout=5)
        assert proc.returncode == 0, f"Unexpected exit code: {proc.returncode}"

        print("PASS: lsp_code_actions_test.py")
        print(f"  codeActions: {titles}")
        print(f"  inlayHints labels: {labels}")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


if __name__ == "__main__":
    main()
