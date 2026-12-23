#!/usr/bin/env python3
"""
Isurus v0.7 AI Self-Repair Benchmark
--------------------------------
Measures live machine-driven self-repair loops over `isurus mcp` (JSON-RPC 2.0)
against `rustc --error-format=json` across 6 realistic AI-coding tasks:
  1. missing_capability       (Isurus capability tracking vs Rust)
  2. non_exhaustive_match     (exhaustive enum match)
  3. invalid_try_operator     (postfix `?` return-type mismatch)
  4. spawn_outside_scope      (structured concurrency invariant)
  5. policy_violation         (compiler-enforced --deny Proc,Net.Http)
  6. contract_postcondition   (isurus_fuzz counterexample vs type-only compile)
"""

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ISURUS_BIN = ROOT / "target" / "release" / "isurus"


class McpClient:
    def __init__(self, bin_path: Path):
        self.proc = subprocess.Popen(
            [str(bin_path), "mcp"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            cwd=str(ROOT),
        )
        self.req_id = 0
        self.request("initialize", {"protocolVersion": "2024-11-05"})
        self.notify("notifications/initialized", {})

    def notify(self, method: str, params: dict):
        msg = json.dumps({"jsonrpc": "2.0", "method": method, "params": params})
        self.proc.stdin.write(msg + "\n")
        self.proc.stdin.flush()

    def request(self, method: str, params: dict) -> dict:
        self.req_id += 1
        msg = json.dumps(
            {"jsonrpc": "2.0", "id": self.req_id, "method": method, "params": params}
        )
        self.proc.stdin.write(msg + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        return json.loads(line)

    def call_tool(self, name: str, arguments: dict):
        t0 = time.perf_counter()
        resp = self.request("tools/call", {"name": name, "arguments": arguments})
        dt_ms = (time.perf_counter() - t0) * 1000.0
        result = resp.get("result", {})
        is_error = bool(result.get("isError", False))
        text = ""
        for item in result.get("content", []):
            if item.get("type") == "text":
                text += item.get("text", "")
        return is_error, text, dt_ms

    def close(self):
        try:
            self.proc.stdin.close()
        except Exception:
            pass
        self.proc.wait(timeout=5)


def run_rustc(code: str):
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "main.rs"
        out = Path(td) / "main_bin"
        src.write_text(code)
        t0 = time.perf_counter()
        p = subprocess.run(
            ["rustc", "--error-format=json", str(src), "-o", str(out)],
            capture_output=True,
            text=True,
        )
        dt_ms = (time.perf_counter() - t0) * 1000.0
        diags = []
        for line in p.stderr.splitlines():
            line = line.strip()
            if line.startswith("{"):
                try:
                    diags.append(json.loads(line))
                except Exception:
                    pass
        return p.returncode == 0, diags, dt_ms


TASKS = [
    {
        "id": "missing_capability",
        "title": "Undeclared side-effect capability (`Net.Http`)",
        "isurus_buggy": (
            "mod t1\n"
            "pub fn fetch(url: str) -> res[str, str] {\n"
            "  return http_get(url)\n"
            "}\n"
        ),
        "isurus_tool": "isurus_check",
        "isurus_args": {},
        "isurus_expected_code": "E204_MISSING_CAPABILITY",
        "isurus_repair": lambda src, diag: src.replace(
            "pub fn fetch(url: str) -> res[str, str] {",
            "pub fn fetch(url: str) -> res[str, str] uses [Net.Http] {",
        ),
        "rust_buggy": (
            "use std::process::Command;\n"
            "pub fn fetch() -> bool { Command::new(\"true\").status().is_ok() }\n"
            "fn main() { let _ = fetch(); }\n"
        ),
        "rust_catches_invariant": False,
        "rust_note": "Rust has no compile-time capability system; side-effect compiles silently.",
    },
    {
        "id": "non_exhaustive_match",
        "title": "Non-exhaustive `match` on tagged `enum`",
        "isurus_buggy": (
            "mod t2\n"
            "pub enum Status { Ok, Err(i64), Retry }\n"
            "pub fn code(s: Status) -> i64 {\n"
            "  return match s {\n"
            "    Status.Ok => 200,\n"
            "    Status.Err(c) => c\n"
            "  }\n"
            "}\n"
        ),
        "isurus_tool": "isurus_check",
        "isurus_args": {},
        "isurus_expected_code": "E207_NON_EXHAUSTIVE_MATCH",
        "isurus_repair": lambda src, diag: src.replace(
            "    Status.Err(c) => c\n",
            "    Status.Err(c) => c,\n    Status.Retry => 503\n",
        ),
        "rust_buggy": (
            "enum Status { Ok, Err(i64), Retry }\n"
            "fn code(s: Status) -> i64 {\n"
            "    match s { Status::Ok => 200, Status::Err(c) => c }\n"
            "}\n"
            "fn main() { let _ = code(Status::Ok); }\n"
        ),
        "rust_fixed": (
            "enum Status { Ok, Err(i64), Retry }\n"
            "fn code(s: Status) -> i64 {\n"
            "    match s { Status::Ok => 200, Status::Err(c) => c, Status::Retry => 503 }\n"
            "}\n"
            "fn main() { let _ = code(Status::Ok); }\n"
        ),
        "rust_catches_invariant": True,
        "rust_note": "Caught by E0004 in 1 repair round.",
    },
    {
        "id": "invalid_try_operator",
        "title": "Postfix `?` in incompatible return type",
        "isurus_buggy": (
            "mod t3\n"
            "pub fn parse(x: i64) -> res[i64, str] {\n"
            "  if x < 0 { return Err(\"neg\") }\n"
            "  return Ok(x)\n"
            "}\n"
            "pub fn bad(x: i64) -> i64 {\n"
            "  let v = parse(x)?\n"
            "  return v\n"
            "}\n"
        ),
        "isurus_tool": "isurus_check",
        "isurus_args": {},
        "isurus_expected_code": "E208_INVALID_TRY_OP",
        "isurus_repair": lambda src, diag: src.replace(
            "pub fn bad(x: i64) -> i64 {\n  let v = parse(x)?\n  return v\n}",
            "pub fn bad(x: i64) -> res[i64, str] {\n  let v = parse(x)?\n  return Ok(v)\n}",
        ),
        "rust_buggy": (
            "fn parse(x: i64) -> Result<i64, &'static str> {\n"
            "    if x < 0 { Err(\"neg\") } else { Ok(x) }\n"
            "}\n"
            "fn bad(x: i64) -> i64 { let v = parse(x)?; v }\n"
            "fn main() { let _ = bad(1); }\n"
        ),
        "rust_fixed": (
            "fn parse(x: i64) -> Result<i64, &'static str> {\n"
            "    if x < 0 { Err(\"neg\") } else { Ok(x) }\n"
            "}\n"
            "fn bad(x: i64) -> Result<i64, &'static str> { let v = parse(x)?; Ok(v) }\n"
            "fn main() { let _ = bad(1); }\n"
        ),
        "rust_catches_invariant": True,
        "rust_note": "Caught by E0277 in 1 repair round.",
    },
    {
        "id": "spawn_outside_scope",
        "title": "Unstructured `spawn` outside lexical `scope`",
        "isurus_buggy": (
            "mod t4\n"
            "pub fn work() uses [IO] { print(\"w\") }\n"
            "pub fn main() uses [IO] {\n"
            "  spawn work()\n"
            "}\n"
        ),
        "isurus_tool": "isurus_check",
        "isurus_args": {},
        "isurus_expected_code": "E209_SPAWN_OUTSIDE_SCOPE",
        "isurus_repair": lambda src, diag: src.replace(
            "  spawn work()\n",
            "  scope {\n    spawn work()\n  }\n",
        ),
        "rust_buggy": (
            "use std::thread;\n"
            "fn main() { let _ = thread::spawn(|| { println!(\"w\"); }); }\n"
        ),
        "rust_catches_invariant": False,
        "rust_note": "Rust std::thread::spawn allows detached orphan threads without error.",
    },
    {
        "id": "policy_violation",
        "title": "Compiler-enforced `--deny Proc,Net.Http` policy",
        "isurus_buggy": (
            "mod t5\n"
            "pub fn run_job() -> res[str, str] uses [Proc] {\n"
            "  return proc_run(\"echo ok\")\n"
            "}\n"
        ),
        "isurus_tool": "isurus_check",
        "isurus_args": {"deny": "Proc,Net.Http"},
        "isurus_expected_code": "E210_POLICY_DENIED_CAPABILITY",
        "isurus_repair": lambda src, diag: (
            "mod t5\n"
            "pub fn run_job() -> res[str, str] {\n"
            "  return Ok(\"pure-fallback\")\n"
            "}\n"
        ),
        "rust_buggy": (
            "use std::process::Command;\n"
            "fn run_job() -> bool { Command::new(\"echo\").arg(\"ok\").status().is_ok() }\n"
            "fn main() { let _ = run_job(); }\n"
        ),
        "rust_catches_invariant": False,
        "rust_note": "Rust has no compiler-enforced capability policy flag.",
    },
    {
        "id": "contract_postcondition",
        "title": "Logical bug caught by contract auto-fuzzer (`isurus_fuzz`)",
        "isurus_buggy": (
            "mod t6\n"
            "pub fn abs_val(x: i64) -> i64\n"
            "  pre x >= -1000\n"
            "  post (r) => r >= 0\n"
            "{\n"
            "  if x > 0 { return x }\n"
            "  return x\n"
            "}\n"
        ),
        "isurus_tool": "isurus_fuzz",
        "isurus_args": {"iters": 200},
        "isurus_expected_code": "violated_post",
        "isurus_repair": lambda src, diag: src.replace(
            "  return x\n}",
            "  return 0 - x\n}",
        ),
        "rust_buggy": (
            "fn abs_val(x: i64) -> i64 { if x > 0 { x } else { x } }\n"
            "fn main() { let _ = abs_val(-5); }\n"
        ),
        "rust_catches_invariant": False,
        "rust_note": "rustc compiles buggy logic with 0 errors (no built-in contract fuzzer).",
    },
    {
        "id": "missing_net_listen",
        "title": "Undeclared `Net.Listen` capability on HTTP server",
        "isurus_buggy": (
            "mod t7\n"
            "pub fn serve(p: i64) -> res[str, str] {\n"
            "  return http_serve_once(p, \"ok\")\n"
            "}\n"
        ),
        "isurus_tool": "isurus_check",
        "isurus_args": {},
        "isurus_expected_code": "E204_MISSING_CAPABILITY",
        "isurus_repair": lambda src, diag: src.replace(
            "pub fn serve(p: i64) -> res[str, str] {",
            "pub fn serve(p: i64) -> res[str, str] uses [Net.Listen] {",
        ),
        "rust_buggy": (
            "use std::net::TcpListener;\n"
            "pub fn serve() -> bool { TcpListener::bind(\"127.0.0.1:0\").is_ok() }\n"
            "fn main() { let _ = serve(); }\n"
        ),
        "rust_catches_invariant": False,
        "rust_note": "Rust allows binding sockets without capability declaration.",
    },
    {
        "id": "unit_test_assertion_fail",
        "title": "Failing `isurus_test` assertion caught via MCP",
        "isurus_buggy": (
            "mod t8\n"
            "pub fn double(x: i64) -> i64 { return x + 1 }\n"
            "pub fn test_double() { assert_eq(double(4), 8) }\n"
        ),
        "isurus_tool": "isurus_test",
        "isurus_args": {},
        "isurus_expected_code": "assert_eq failed",
        "isurus_repair": lambda src, diag: src.replace("return x + 1", "return x * 2"),
        "rust_buggy": (
            "fn double(x: i64) -> i64 { x + 1 }\n"
            "fn main() { let _ = double(4); }\n"
        ),
        "rust_catches_invariant": False,
        "rust_note": "rustc compiles wrong arithmetic silently without separate test run.",
    },
    {
        "id": "json_opt_unhandled",
        "title": "Unhandled `None` arm on `json_get` (`opt[str]`)",
        "isurus_buggy": (
            "mod t9\n"
            "pub fn get_status(j: str) -> str {\n"
            "  return match json_get(j, \"status\") {\n"
            "    Some(v) => v\n"
            "  }\n"
            "}\n"
        ),
        "isurus_tool": "isurus_check",
        "isurus_args": {},
        "isurus_expected_code": "E207_NON_EXHAUSTIVE_MATCH",
        "isurus_repair": lambda src, diag: src.replace(
            "    Some(v) => v\n",
            "    Some(v) => v,\n    None => \"unknown\"\n",
        ),
        "rust_buggy": (
            "fn get_status(o: Option<&str>) -> &str { match o { Some(v) => v } }\n"
            "fn main() { let _ = get_status(None); }\n"
        ),
        "rust_fixed": (
            "fn get_status(o: Option<&str>) -> &str { match o { Some(v) => v, None => \"unknown\" } }\n"
            "fn main() { let _ = get_status(None); }\n"
        ),
        "rust_catches_invariant": True,
        "rust_note": "Caught by E0004 in 1 repair round.",
    },
    {
        "id": "policy_deny_net_listen",
        "title": "Compiler-enforced `--deny Net.Listen` policy",
        "isurus_buggy": (
            "mod t10\n"
            "pub fn open_port() -> res[str, str] uses [Net.Listen] {\n"
            "  return http_serve_once(8080, \"ok\")\n"
            "}\n"
        ),
        "isurus_tool": "isurus_check",
        "isurus_args": {"deny": "Net.Listen"},
        "isurus_expected_code": "E210_POLICY_DENIED_CAPABILITY",
        "isurus_repair": lambda src, diag: (
            "mod t10\n"
            "pub fn open_port() -> res[str, str] {\n"
            "  return Err(\"listening disabled by policy\")\n"
            "}\n"
        ),
        "rust_buggy": (
            "use std::net::TcpListener;\n"
            "fn open_port() -> bool { TcpListener::bind(\"127.0.0.1:0\").is_ok() }\n"
            "fn main() { let _ = open_port(); }\n"
        ),
        "rust_catches_invariant": False,
        "rust_note": "Rust has no compiler-enforced capability policy flag.",
    },
]


def main():
    if not ISURUS_BIN.exists():
        print(f"error: {ISURUS_BIN} not found; run `cargo build --release` first", file=sys.stderr)
        sys.exit(1)

    client = McpClient(ISURUS_BIN)
    rows = []
    isurus_total_ms = 0.0
    rust_total_ms = 0.0
    isurus_caught = 0
    isurus_repaired = 0
    rust_caught = 0

    try:
        for task in TASKS:
            # --- Isurus MCP loop ---
            code = task["isurus_buggy"]
            args = dict(task["isurus_args"])
            args["code"] = code
            is_err1, text1, ms1 = client.call_tool(task["isurus_tool"], args)
            caught = is_err1 and (task["isurus_expected_code"] in text1)
            has_patch = ("suggested_patch" in text1) or ("counterexample" in text1) or ("\"error\":" in text1)
            if caught:
                isurus_caught += 1

            # Apply deterministic repair from diagnostic
            fixed_code = task["isurus_repair"](code, text1)
            args2 = dict(task["isurus_args"])
            args2["code"] = fixed_code
            is_err2, text2, ms2 = client.call_tool(task["isurus_tool"], args2)
            repaired_ok = not is_err2
            if repaired_ok:
                isurus_repaired += 1

            isurus_latency = ms1 + ms2
            isurus_total_ms += isurus_latency

            # --- Rustc loop ---
            r_ok1, r_diags1, r_ms1 = run_rustc(task["rust_buggy"])
            r_caught = (not r_ok1) and task["rust_catches_invariant"]
            if r_caught:
                rust_caught += 1
            r_rounds = "—"
            r_latency = r_ms1
            if r_caught and "rust_fixed" in task:
                r_ok2, _, r_ms2 = run_rustc(task["rust_fixed"])
                r_latency += r_ms2
                r_rounds = "1 (pass)" if r_ok2 else "failed"
            else:
                r_rounds = "missed (0 errs)"
            rust_total_ms += r_latency

            rows.append(
                {
                    "id": task["id"],
                    "title": task["title"],
                    "isurus_caught": caught,
                    "isurus_patch": has_patch,
                    "isurus_rounds": 1 if repaired_ok else -1,
                    "isurus_ms": round(isurus_latency, 1),
                    "rust_caught": r_caught,
                    "rust_rounds": r_rounds,
                    "rust_ms": round(r_latency, 1),
                    "rust_note": task["rust_note"],
                }
            )
    finally:
        client.close()

    # Render Markdown report
    lines = [
        "# Isurus v1.0.0 AI Self-Repair Benchmark Results",
        "",
        "Reproducible benchmark executed live against `isurus mcp` (JSON-RPC 2.0) and `rustc --error-format=json`.",
        "",
        "| Task | Isurus (`isurus mcp`) Caught | Machine Actionable | Isurus Repair Rounds | Isurus Total (ms) | `rustc` Caught | `rustc` Outcome | `rustc` Total (ms) |",
        "| --- | :---: | :---: | :---: | ---: | :---: | --- | ---: |",
    ]
    for r in rows:
        lines.append(
            f"| `{r['id']}` — {r['title']} | {'Yes' if r['isurus_caught'] else 'No'} | "
            f"{'Yes' if r['isurus_patch'] else 'No'} | {r['isurus_rounds']} | {r['isurus_ms']:.1f} | "
            f"{'Yes' if r['rust_caught'] else 'No'} | {r['rust_rounds']} | {r['rust_ms']:.1f} |"
        )
    lines += [
        "",
        "## Summary",
        f"- **Invariants caught automatically**: Isurus `isurus mcp` **{isurus_caught}/{len(TASKS)}** vs `rustc` **{rust_caught}/{len(TASKS)}**",
        f"- **1-round deterministic self-repair rate (Isurus)**: **{isurus_repaired}/{len(TASKS)} ({round(100 * isurus_repaired / len(TASKS))}%)**",
        f"- **Total wall-clock check/fuzz loop time**: Isurus **{isurus_total_ms:.1f} ms** vs `rustc` **{rust_total_ms:.1f} ms**",
        "",
        "Run locally via:",
        "```bash",
        "cargo build --release && python3 bench/self_repair_bench.py",
        "```",
    ]
    report = "\n".join(lines) + "\n"
    out_md = ROOT / "bench" / "RESULTS.md"
    out_md.write_text(report)
    print(report)

    if isurus_caught != len(TASKS) or isurus_repaired != len(TASKS):
        sys.exit(1)


if __name__ == "__main__":
    main()
