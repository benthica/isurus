#!/usr/bin/env python3
"""Lightweight C99 vs isurus-cranelift parity and latency benchmark harness.

Runs representative .isr programs through both `--backend c99` and
`--backend cranelift`, asserts exact stdout/exit-code parity, measures:
  - C99 compile-only (`isurus build --no-cache`)
  - C99 binary run-only
  - C99 end-to-end (`isurus run --backend c99`)
  - Cranelift end-to-end (`isurus run --backend cranelift`)
and reports median/min/max timings plus speedup ratios and observed fallback cases.
"""

from __future__ import annotations

import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

PROGRAMS: list[tuple[str, str, int, str]] = [
    (
        "hello_print",
        """mod p_hello
pub fn main() -> i64
    uses [IO]
{
    print("hello parity")
    print_i64(42)
    return 0
}
""",
        0,
        "hello parity\n42\n",
    ),
    (
        "arith_prec",
        """mod p_arith
pub fn main() -> i64
    uses [IO]
{
    print_i64(7 + 5)
    print_i64(7 - 12)
    print_i64(6 * 7)
    print_i64(-7 / 2)
    print_i64(-7 % 2)
    print_i64(2 + 3 * 4 - 1)
    let x: i64 = 10
    let y: i64 = 3
    print_i64((x + y) * (x - y))
    if x > y && y > 0 {
        print("cond_true")
    } else {
        print("cond_false")
    }
    return 0
}
""",
        0,
        "12\n-5\n42\n-3\n-1\n13\n91\ncond_true\n",
    ),
    (
        "loop_sum_1k",
        """mod p_loop
pub fn main() -> i64
    uses [IO]
{
    let mut i: i64 = 0
    let mut sum: i64 = 0
    while i < 1000 {
        i = i + 1
        if i % 2 == 0 {
            continue
        }
        sum = sum + i
    }
    print_i64(sum)
    return 0
}
""",
        0,
        "250000\n",
    ),
    (
        "fib_15",
        """mod p_fib
fn fib(n: i64) -> i64 {
    if n <= 1 {
        return n
    }
    return fib(n - 1) + fib(n - 2)
}
pub fn main() -> i64
    uses [IO]
{
    print_i64(fib(15))
    return 0
}
""",
        0,
        "610\n",
    ),
    (
        "fib_22",
        """mod p_fib22
fn fib(n: i64) -> i64 {
    if n <= 1 {
        return n
    }
    return fib(n - 1) + fib(n - 2)
}
pub fn main() -> i64
    uses [IO]
{
    print_i64(fib(22))
    return 0
}
""",
        0,
        "17711\n",
    ),
    (
        "trap_div0",
        """mod p_div0
fn div_rt(a: i64, b: i64) -> i64 {
    return a / b
}
pub fn main() -> i64
    uses [IO]
{
    let c: i64 = div_rt(10, 0)
    print_i64(c)
    return 0
}
""",
        106,
        "",
    ),
    (
        "trap_overflow",
        """mod p_ovf
pub fn main() -> i64
    uses [IO]
{
    let a: i64 = 9223372036854775807
    let b: i64 = 1
    let c: i64 = a + b
    print_i64(c)
    return 0
}
""",
        106,
        "",
    ),
]

FALLBACK_CASES: list[tuple[str, str]] = [
    (
        "struct_type",
        """mod fb_struct
struct Point { x: i64, y: i64 }
pub fn main() -> i64 uses [IO] {
    let p: Point = Point { x: 3, y: 4 }
    print_i64(p.x + p.y)
    return 0
}
""",
    ),
    (
        "extern_ffi",
        """mod fb_ffi
extern fn abs(x: i64) -> i64
    uses [FFI]
pub fn main() -> i64 uses [FFI, IO] {
    print_i64(abs(-7))
    return 0
}
""",
    ),
    (
        "secret_type",
        """mod fb_secret
fn check(k: secret[i64]) -> i64 {
    return 0
}
pub fn main() -> i64 {
    return 0
}
""",
    ),
    (
        "unsupported_builtin",
        """mod fb_builtin
pub fn main() -> i64 uses [IO] {
    print_i64(f64_to_i64(3.14))
    return 0
}
""",
    ),
]


def find_bin(env_name: str, candidates: list[Path], path_name: str) -> Path:
    val = os.environ.get(env_name, "").strip()
    if val:
        p = Path(val)
        if p.is_file():
            return p
    for c in candidates:
        if c.is_file():
            return c
    found = shutil.which(path_name)
    if found:
        return Path(found)
    raise SystemExit(f"error: could not locate {path_name} binary")


def run_timed(cmd: list[str], env: dict[str, str]) -> tuple[subprocess.CompletedProcess[str], float]:
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, env=env, text=True, capture_output=True)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    return proc, dt_ms


def main() -> int:
    iters = int(sys.argv[1]) if len(sys.argv) > 1 else 5
    isurus = find_bin(
        "ISURUS_BIN",
        [REPO_ROOT / "target/release/isurus", REPO_ROOT / "target/debug/isurus"],
        "isurus",
    )
    cranelift = find_bin(
        "ISURUS_CRANELIFT",
        [
            REPO_ROOT / "tools/isurus-cranelift/target/release/isurus-cranelift",
            REPO_ROOT / "tools/isurus-cranelift/target/debug/isurus-cranelift",
        ],
        "isurus-cranelift",
    )
    env = os.environ.copy()
    env["ISURUS_CRANELIFT"] = str(cranelift)

    print(f"Environment: {platform.system()} {platform.release()} ({platform.machine()})")
    print(f"isurus: {isurus}")
    print(f"isurus-cranelift: {cranelift}")
    print(f"Iterations per program: {iters} (after 1 warmup)\n")

    failures = 0
    with tempfile.TemporaryDirectory(prefix="isurus_parity_bench_") as tmpdir:
        tmp = Path(tmpdir)
        print("## Parity & Latency Results\n")
        print(
            "| Program | Exit | Parity | C99 Compile (ms) | C99 Run (ms) | C99 E2E (ms) | Cranelift E2E (ms) | E2E Speedup (C99/CL) |"
        )
        print("|---|---:|---|---:|---:|---:|---:|---:|")

        for name, src, exp_exit, exp_stdout in PROGRAMS:
            fpath = tmp / f"{name}.isr"
            bin_path = tmp / f"{name}.bin"
            fpath.write_text(src, encoding="utf-8")

            # Warmup
            run_timed([str(isurus), "run", "--backend", "c99", str(fpath)], env)
            run_timed([str(isurus), "run", "--backend", "cranelift", str(fpath)], env)

            c99_compile_ms: list[float] = []
            c99_run_ms: list[float] = []
            c99_e2e_ms: list[float] = []
            cl_e2e_ms: list[float] = []
            parity_ok = True
            last_exit = -1

            for _ in range(iters):
                if bin_path.exists():
                    bin_path.unlink()
                bproc, bms = run_timed(
                    [str(isurus), "build", "--no-cache", str(fpath), "-o", str(bin_path)],
                    env,
                )
                c99_compile_ms.append(bms)
                if bproc.returncode != 0:
                    parity_ok = False
                    print(f"  FAIL {name} build: {bproc.stderr.strip()}", file=sys.stderr)
                else:
                    rproc, rms = run_timed([str(bin_path)], env)
                    c99_run_ms.append(rms)
                    if rproc.returncode != exp_exit or rproc.stdout != exp_stdout:
                        parity_ok = False

                cproc, cms = run_timed([str(isurus), "run", "--backend", "c99", str(fpath)], env)
                clproc, clms = run_timed(
                    [str(isurus), "run", "--backend", "cranelift", str(fpath)], env
                )
                c99_e2e_ms.append(cms)
                cl_e2e_ms.append(clms)
                last_exit = cproc.returncode

                if (
                    cproc.returncode != exp_exit
                    or clproc.returncode != exp_exit
                    or cproc.stdout != exp_stdout
                    or clproc.stdout != exp_stdout
                ):
                    parity_ok = False
                    print(
                        f"  MISMATCH {name}: c99=({cproc.returncode}, {cproc.stdout!r}) "
                        f"cl=({clproc.returncode}, {clproc.stdout!r})",
                        file=sys.stderr,
                    )

            if not parity_ok:
                failures += 1

            med_comp = statistics.median(c99_compile_ms) if c99_compile_ms else float("nan")
            med_run = statistics.median(c99_run_ms) if c99_run_ms else float("nan")
            med_c99 = statistics.median(c99_e2e_ms)
            med_cl = statistics.median(cl_e2e_ms)
            speedup = med_c99 / med_cl if med_cl > 0 else float("inf")
            status = "PASS" if parity_ok else "FAIL"
            print(
                f"| `{name}` | `{last_exit}` | {status} | {med_comp:.2f} | {med_run:.2f} | "
                f"{med_c99:.2f} | {med_cl:.2f} | {speedup:.2f}x |"
            )

        print("\n## Fallback Cases Observed (`--backend auto` / `--backend cranelift`)\n")
        print("| Case | `--backend auto` Exit | `--backend cranelift` Exit | Fallback Reason |")
        print("|---|---:|---:|---|")
        for name, src in FALLBACK_CASES:
            fpath = tmp / f"{name}.isr"
            fpath.write_text(src, encoding="utf-8")
            aproc, _ = run_timed([str(isurus), "run", "--backend", "auto", str(fpath)], env)
            clproc, _ = run_timed([str(isurus), "run", "--backend", "cranelift", str(fpath)], env)
            reason = (clproc.stderr or aproc.stderr).strip().replace("\n", " ")
            print(
                f"| `{name}` | `{aproc.returncode}` | `{clproc.returncode}` | `{reason}` |"
            )

    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
