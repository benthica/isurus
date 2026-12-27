#!/usr/bin/env python3
"""C99 vs Cranelift/auto backend comparison (Gate 6).

Runs matched `.isr` workloads under `isurus run --backend c99` and
`--backend auto` with `ISURUS_CRANELIFT` pointing at the standalone companion,
recording wall-clock time, exit code, stdout parity, and fallback events.
C99 remains the authoritative reference backend; this harness supplies the
correctness/performance evidence required before any promotion discussion.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import platform
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ISURUS = str(
    REPO_ROOT / "target" / "release" / ("isurus.exe" if os.name == "nt" else "isurus")
)
DEFAULT_CRANELIFT = str(
    REPO_ROOT
    / "tools"
    / "isurus-cranelift"
    / "target"
    / "release"
    / ("isurus-cranelift.exe" if os.name == "nt" else "isurus-cranelift")
)
# Kept separate from bench/workloads, whose long string programs the JIT cannot finish in CI.
DEFAULT_WORKLOADS = ["hello", "collatz", "dot2d", "str_concat", "str_len"]


def norm_lf(s: str) -> str:
    return s.replace("\r\n", "\n").replace("\r", "\n")


def run_one(isurus: Path, backend: str, src: Path, env: dict[str, str], timeout: int) -> dict[str, Any]:
    t0 = time.perf_counter_ns()
    proc = subprocess.run(
        [str(isurus), "run", "--backend", backend, "--no-manifest", str(src)],
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
        env=env,
    )
    elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
    execution = "unverified"
    if backend == "c99" or "isurus: falling back to C99" in proc.stderr:
        execution = "c99"
    elif "isurus-cranelift: executing native JIT" in proc.stderr:
        execution = "native_jit"
    elif "isurus-cranelift: executing YDIR evaluator" in proc.stderr:
        execution = "evaluator"
    return {
        "exit_code": proc.returncode,
        "stdout": norm_lf(proc.stdout).strip(),
        "stderr": norm_lf(proc.stderr).strip(),
        "elapsed_ms": round(elapsed_ms, 3),
        "fell_back_to_c99": "falling back to C99" in proc.stderr,
        "execution": execution,
    }


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Compare C99 vs Cranelift/auto backends.")
    p.add_argument("--isurus", default=DEFAULT_ISURUS)
    p.add_argument("--cranelift", default=DEFAULT_CRANELIFT)
    p.add_argument("--src-dir", default=str(REPO_ROOT / "bench" / "backend_workloads"))
    p.add_argument("--workloads", nargs="+", default=DEFAULT_WORKLOADS)
    p.add_argument("--runs", type=int, default=3)
    p.add_argument("--timeout", type=int, default=120)
    p.add_argument("--json", default=str(REPO_ROOT / "bench" / "out" / "backend_compare.json"))
    args = p.parse_args()
    if args.runs < 1:
        p.error("--runs must be positive")
    return args


def main() -> int:
    args = parse_args()
    isurus = Path(args.isurus)
    cranelift = Path(args.cranelift).resolve()
    src_dir = Path(args.src_dir)
    for label, path in (("isurus", isurus), ("cranelift", cranelift), ("src-dir", src_dir)):
        if not path.exists():
            print(f"error: {label} not found: {path}", file=sys.stderr)
            return 2

    env = os.environ.copy()
    env["ISURUS_CRANELIFT"] = str(cranelift)
    env["ISURUS_JIT_VERIFY"] = "trace"
    rows: list[dict[str, Any]] = []
    all_ok = True

    for name in args.workloads:
        src = src_dir / f"{name}.isr"
        if not src.is_file():
            print(f"FAIL {name}: {src} not found", flush=True)
            all_ok = False
            continue
        c99_samples: list[float] = []
        auto_samples: list[float] = []
        c99_ref: dict[str, Any] | None = None
        auto_ref: dict[str, Any] | None = None
        execution_counts: dict[str, int] = {}
        match = True
        for _ in range(args.runs):
            a = run_one(isurus, "auto", src, env, args.timeout)
            c = run_one(isurus, "c99", src, env, args.timeout)
            engine = a["execution"]
            execution_counts[engine] = execution_counts.get(engine, 0) + 1
            match &= (
                a["exit_code"] == c["exit_code"] == 0
                and a["stdout"] == c["stdout"]
                and (c99_ref is None or c["stdout"] == c99_ref["stdout"])
                and engine != "unverified"
            )
            auto_samples.append(a["elapsed_ms"])
            c99_samples.append(c["elapsed_ms"])
            c99_ref = c
            auto_ref = a
        assert c99_ref is not None and auto_ref is not None
        all_ok &= match
        c99_med = statistics.median(c99_samples)
        auto_med = statistics.median(auto_samples)
        row = {
            "workload": name,
            "outputs_match": match,
            "c99": {**c99_ref, "median_ms": round(c99_med, 3)},
            "auto": {**auto_ref, "median_ms": round(auto_med, 3)},
            "auto_execution_counts": execution_counts,
            "auto_over_c99": round(auto_med / c99_med, 2) if c99_med > 0 else None,
        }
        rows.append(row)
        print(
            f"{name:12s} | match={match} | c99={c99_med:7.3f} ms | auto={auto_med:7.3f} ms "
            f"| execution={execution_counts}",
            flush=True,
        )

    payload = {
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "platform": platform.platform(),
        "isurus": str(isurus),
        "cranelift": str(cranelift),
        "runs": args.runs,
        "all_outputs_match": all_ok,
        "workloads": rows,
    }
    out = Path(args.json)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {out} | Overall: {'PASS' if all_ok else 'FAIL'}")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
