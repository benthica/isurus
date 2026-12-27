#!/usr/bin/env python3
"""Compiler program fuzzer for Isurus.

Generates *valid* `.isr` programs (deterministically from `--seed`) that
exercise the areas most prone to codegen / Perceus-RC / concurrency bugs:
`vec`, `map`, dynamic `str`, closures (including RC captures), and `spawn`.

For each generated program the harness:
  1. Runs `isurus check` to confirm the program is well-typed and capability-clean.
  2. Compiles and runs both `--debug` and `--release` builds, comparing stdout,
     exit code, and `rc_live()` (RC leak detector).
  3. Optionally compiles the emitted C with ASan/UBSan (and TSan when supported)
     and runs the sanitized binary, catching memory / data-race regressions.

Failures are saved as replayable `.isr` artifacts plus a `failures.jsonl` log.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ISURUS = str(
    REPO_ROOT / "target" / "release" / ("isurus.exe" if os.name == "nt" else "isurus")
)
DEFAULT_OUT = REPO_ROOT / "bench" / "out" / "compiler_fuzz"


def run_cmd(
    cmd: list[str],
    cwd: Path | None = None,
    timeout: int = 60,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
        env=env,
    )


# ---------------------------------------------------------------------------
# Program generator: every template below is designed to pass `isurus check`.
# ---------------------------------------------------------------------------

def gen_vec_stmt(rng: random.Random, indent: str, counter: list[int]) -> str:
    suffix = counter[0]
    counter[0] += 1
    n = rng.randint(1, 6)
    vals = [rng.randint(-50, 50) for _ in range(n)]
    literal = ", ".join(str(v) for v in vals)
    kind = rng.choice(["push", "sum", "alias", "index", "str_vec", "nested"])
    if kind == "push":
        return (
            f"{indent}let mut v{suffix}: vec[i64] = [{literal}]\n"
            f"{indent}v{suffix}.push({rng.randint(-100, 100)})\n"
            f"{indent}acc = acc + v{suffix}.len()\n"
        )
    if kind == "sum":
        return (
            f"{indent}let v{suffix}: vec[i64] = [{literal}]\n"
            f"{indent}for x in v{suffix} {{\n"
            f"{indent}    acc = acc + x\n"
            f"{indent}}}\n"
        )
    if kind == "alias":
        return (
            f"{indent}let mut v{suffix}: vec[i64] = [{literal}]\n"
            f"{indent}let w{suffix} = v{suffix}\n"
            f"{indent}acc = acc + w{suffix}.len() + v{suffix}.len()\n"
        )
    if kind == "index":
        idx = rng.randrange(n)
        return (
            f"{indent}let v{suffix}: vec[i64] = [{literal}]\n"
            f"{indent}acc = acc + v{suffix}[{idx}]\n"
        )
    if kind == "str_vec":
        parts = ", ".join(f'"s{i}"' for i in range(rng.randint(1, 4)))
        return (
            f"{indent}let vs{suffix}: vec[str] = [{parts}]\n"
            f"{indent}let mut joined{suffix} = \"\"\n"
            f"{indent}for s in vs{suffix} {{\n"
            f"{indent}    joined{suffix} = str_concat(joined{suffix}, s)\n"
            f"{indent}}}\n"
            f"{indent}acc = acc + str_len(joined{suffix})\n"
        )
    inner = ", ".join(str(rng.randint(-10, 10)) for _ in range(rng.randint(1, 3)))
    return (
        f"{indent}let mut inner{suffix}: vec[i64] = [{inner}]\n"
        f"{indent}let mut outer{suffix}: vec[vec[i64]] = [inner{suffix}]\n"
        f"{indent}acc = acc + outer{suffix}.len()\n"
    )


def gen_map_stmt(rng: random.Random, indent: str, counter: list[int]) -> str:
    suffix = counter[0]
    counter[0] += 1
    keys = ["alpha", "beta", "gamma", "delta"]
    chosen = rng.sample(keys, rng.randint(1, 3))
    sets = "\n".join(
        f"{indent}m{suffix}.set(\"{k}\", {rng.randint(1, 99)})" for k in chosen
    )
    probe = rng.choice(chosen)
    return (
        f"{indent}let mut m{suffix}: map[str, i64] = map[str, i64]()\n"
        f"{sets}\n"
        f"{indent}let snap{suffix} = m{suffix}\n"
        f"{indent}m{suffix}.set(\"{probe}\", {rng.randint(100, 999)})\n"
        f"{indent}let got{suffix} = match m{suffix}.get(\"{probe}\") {{\n"
        f"{indent}    Some(v) => v,\n"
        f"{indent}    None => 0,\n"
        f"{indent}}}\n"
        f"{indent}let old{suffix} = match snap{suffix}.get(\"{probe}\") {{\n"
        f"{indent}    Some(v) => v,\n"
        f"{indent}    None => 0,\n"
        f"{indent}}}\n"
        f"{indent}acc = acc + got{suffix} + old{suffix}\n"
    )


def gen_str_stmt(rng: random.Random, indent: str, counter: list[int]) -> str:
    suffix = counter[0]
    counter[0] += 1
    a = rng.choice(["alpha", "beta", "x", "hello"])
    b = rng.choice(["gamma", "y", "world", "42"])
    return (
        f"{indent}let s{suffix} = str_concat(\"{a}\", \"{b}\")\n"
        f"{indent}acc = acc + str_len(s{suffix})\n"
        f"{indent}if str_contains(s{suffix}, \"{a}\") {{\n"
        f"{indent}    acc = acc + 1\n"
        f"{indent}}}\n"
    )


def gen_closure_stmt(rng: random.Random, indent: str, counter: list[int]) -> str:
    suffix = counter[0]
    counter[0] += 1
    kind = rng.choice(["scalar", "vec_capture", "map_capture", "str_capture", "higher_order"])
    base = rng.randint(1, 20)
    if kind == "scalar":
        return (
            f"{indent}let base{suffix}: i64 = {base}\n"
            f"{indent}let f{suffix}: fn(x: i64) -> i64 = fn(x: i64) -> i64 {{\n"
            f"{indent}    return base{suffix} + x\n"
            f"{indent}}}\n"
            f"{indent}acc = acc + f{suffix}({rng.randint(1, 30)})\n"
        )
    if kind == "vec_capture":
        vals = ", ".join(str(rng.randint(1, 20)) for _ in range(rng.randint(1, 4)))
        return (
            f"{indent}let cap{suffix}: vec[i64] = [{vals}]\n"
            f"{indent}let f{suffix} = fn(extra: i64) -> i64 {{\n"
            f"{indent}    let mut t: i64 = extra\n"
            f"{indent}    for n in cap{suffix} {{\n"
            f"{indent}        t = t + n\n"
            f"{indent}    }}\n"
            f"{indent}    return t\n"
            f"{indent}}}\n"
            f"{indent}acc = acc + f{suffix}({base})\n"
        )
    if kind == "map_capture":
        return (
            f"{indent}let mut tmp{suffix}: map[str, i64] = map[str, i64]()\n"
            f"{indent}tmp{suffix}.set(\"k\", {base})\n"
            f"{indent}let cap{suffix} = tmp{suffix}\n"
            f"{indent}let f{suffix} = fn(delta: i64) -> i64 {{\n"
            f"{indent}    return delta + cap{suffix}.len()\n"
            f"{indent}}}\n"
            f"{indent}acc = acc + f{suffix}({base})\n"
        )
    if kind == "str_capture":
        return (
            f"{indent}let cap{suffix} = str_concat(\"pre\", \"post\")\n"
            f"{indent}let f{suffix} = fn(delta: i64) -> i64 {{\n"
            f"{indent}    return delta + str_len(cap{suffix})\n"
            f"{indent}}}\n"
            f"{indent}acc = acc + f{suffix}({base})\n"
        )
    return (
        f"{indent}let g{suffix}: fn(i64) -> i64 = fn(x: i64) -> i64 {{\n"
        f"{indent}    return x * 2\n"
        f"{indent}}}\n"
        f"{indent}let apply{suffix} = fn(f: fn(i64) -> i64, v: i64) -> i64 {{\n"
        f"{indent}    return f(v)\n"
        f"{indent}}}\n"
        f"{indent}acc = acc + apply{suffix}(g{suffix}, {base})\n"
    )


def gen_spawn_stmt(rng: random.Random, indent: str, counter: list[int]) -> str:
    suffix = counter[0]
    counter[0] += 1
    # Spawn args must be Send (scalars only): vec/map/str captures are rejected by E215/E238.
    return (
        f"{indent}scope {{\n"
        f"{indent}    spawn fuzz_worker({suffix}, {rng.randint(1, 50)})\n"
        f"{indent}}}\n"
    )


def generate_program(rng: random.Random, idx: int) -> str:
    counter = [0]
    generators = [
        (gen_vec_stmt, 4),
        (gen_map_stmt, 3),
        (gen_str_stmt, 2),
        (gen_closure_stmt, 4),
        (gen_spawn_stmt, 2),
    ]
    pool = [fn for fn, weight in generators for _ in range(weight)]
    stmts = [rng.choice(pool)(rng, "    ", counter) for _ in range(rng.randint(3, 8))]
    body = "".join(stmts)
    return (
        f"mod fuzz_gen_{idx}\n\n"
        "fn fuzz_worker(id: i64, delta: i64)\n"
        "    uses [IO]\n"
        "{\n"
        "    print_i64(id + delta)\n"
        "}\n\n"
        "pub fn main() -> i64\n"
        "    uses [IO]\n"
        "{\n"
        "    let mut acc: i64 = 0\n"
        f"{body}"
        "    print_i64(acc)\n"
        "    print_i64(rc_live())\n"
        "    return 0\n"
        "}\n"
    )


# ---------------------------------------------------------------------------
# Sanitizer support
# ---------------------------------------------------------------------------

def detect_sanitizers(cc: str) -> dict[str, bool]:
    """Probe which sanitizers the C compiler actually supports on this host."""
    result = {"asan": False, "tsan": False}
    if shutil.which(cc) is None:
        return result
    with tempfile.TemporaryDirectory() as td:
        probe = Path(td) / "probe.c"
        probe.write_text("int main(void) { return 0; }\n", encoding="utf-8")
        for name, flag in (("asan", "-fsanitize=address,undefined"), ("tsan", "-fsanitize=thread")):
            out = Path(td) / f"probe_{name}"
            cmd = [cc, "-std=c99", flag, str(probe), "-o", str(out)]
            if sys.platform == "win32":
                cmd.append("-pthread")
            elif name == "tsan":
                cmd.append("-pthread")
            p = run_cmd(cmd, timeout=30)
            result[name] = p.returncode == 0
    return result


def sanitizer_env(san: str) -> dict[str, str]:
    env = os.environ.copy()
    if san == "asan":
        env.setdefault("ASAN_OPTIONS", "detect_leaks=1:halt_on_error=1")
    else:
        env.setdefault("TSAN_OPTIONS", "halt_on_error=1")
    return env


def sanitize_c(
    cc: str,
    emit_c_path: Path,
    san: str,
    work_dir: Path,
    repo_root: Path,
) -> tuple[bool, str, int]:
    out_bin = work_dir / f"fuzz_{san}{'.exe' if os.name == 'nt' else ''}"
    flag = "-fsanitize=address,undefined" if san == "asan" else "-fsanitize=thread"
    cmd = [cc, "-std=c99", "-O1", "-g", flag, f"-I{repo_root / 'runtime'}"]
    if sys.platform != "win32" or "clang" in cc.lower():
        cmd.append("-pthread")
    cmd += [str(emit_c_path), "-o", str(out_bin)]
    if sys.platform == "win32" and "clang" not in cc.lower():
        cmd += ["-lws2_32", "-lbcrypt"]
    p = run_cmd(cmd, cwd=work_dir, timeout=90)
    if p.returncode != 0:
        return False, p.stderr.strip(), -1
    try:
        r = run_cmd(
            [str(out_bin)],
            cwd=work_dir,
            timeout=90,
            env=sanitizer_env(san),
        )
    except subprocess.TimeoutExpired:
        return False, f"{san} binary timed out", 124
    detail = (r.stdout + "\n" + r.stderr).strip()
    return r.returncode == 0, detail, r.returncode


# ---------------------------------------------------------------------------
# Main harness
# ---------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Fuzz valid Isurus programs (vec/map/str/closure/spawn).")
    p.add_argument("--isurus", default=DEFAULT_ISURUS, help="Path to isurus compiler binary")
    p.add_argument("--cranelift", default="", help="Optional path to isurus-cranelift companion for auto-backend parity")
    p.add_argument("--cc", default="cc", help="C compiler for ASan/UBSan/TSan checks")
    p.add_argument("--seed", type=int, default=0x9E3779B97F4A7C15, help="Deterministic PRNG seed")
    p.add_argument("--iterations", type=int, default=25, help="Number of generated programs")
    p.add_argument("--sanitizers", choices=["auto", "asan", "tsan", "none"], default="auto")
    p.add_argument("--artifacts", default=str(DEFAULT_OUT), help="Directory for failures and logs")
    p.add_argument("--keep-temp", action="store_true", help="Keep per-iteration temp files")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    isurus = Path(args.isurus)
    if not isurus.is_file():
        print(f"error: isurus binary not found: {isurus}", file=sys.stderr)
        return 2

    artifacts = Path(args.artifacts)
    artifacts.mkdir(parents=True, exist_ok=True)
    failures_dir = artifacts / "failures"
    failures_dir.mkdir(parents=True, exist_ok=True)
    log_path = artifacts / "failures.jsonl"

    if args.sanitizers == "auto":
        supported = detect_sanitizers(args.cc)
        active = [s for s in ("asan", "tsan") if supported[s]]
    elif args.sanitizers == "none":
        active = []
    else:
        active = [args.sanitizers]
    print(f"Sanitizers: {active or 'none'} (cc={args.cc})", flush=True)

    cranelift = Path(args.cranelift) if args.cranelift else None
    if cranelift is not None and not cranelift.is_file():
        print(f"error: cranelift binary not found: {cranelift}", file=sys.stderr)
        return 2

    rng = random.Random(args.seed)
    failures: list[dict[str, Any]] = []
    checked = 0
    debug_ok = 0
    release_ok = 0
    sanitizer_runs = 0
    cranelift_runs = 0

    for idx in range(args.iterations):
        src_text = generate_program(rng, idx)
        work = Path(tempfile.mkdtemp(prefix=f"isurus_fuzz_{idx}_"))
        src = work / f"fuzz_{idx}.isr"
        src.write_text(src_text, encoding="utf-8")

        def record_fail(kind: str, detail: str) -> None:
            entry = {
                "timestamp_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "seed": args.seed,
                "iteration": idx,
                "kind": kind,
                "detail": detail[-4000:],
                "source": str(src),
            }
            failures.append(entry)
            with log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry) + "\n")
            saved = failures_dir / f"seed{args.seed}_iter{idx}_{kind}.isr"
            saved.write_text(src_text, encoding="utf-8")
            print(f"  [FAIL {kind}] iter={idx} -> {saved}", flush=True)

        chk = run_cmd([str(isurus), "check", str(src)], cwd=work, timeout=60)
        if chk.returncode != 0:
            # Generator produced an invalid program: this is a harness bug, not a compiler bug.
            record_fail("generator_invalid", chk.stdout + "\n" + chk.stderr)
            if not args.keep_temp:
                shutil.rmtree(work, ignore_errors=True)
            continue
        checked += 1

        results: dict[str, tuple[str, str, int]] = {}
        for mode, flags in (("debug", ["--debug"]), ("release", ["--release"])):
            bin_name = f"fuzz_{idx}_{mode}{'.exe' if os.name == 'nt' else ''}"
            out_bin = work / bin_name
            b = run_cmd(
                [str(isurus), "build", *flags, "--no-manifest", "--no-cache", str(src), "-o", str(out_bin)],
                cwd=work,
                timeout=90,
            )
            if b.returncode != 0 or not out_bin.is_file():
                record_fail(f"{mode}_build", b.stdout + "\n" + b.stderr)
                results[mode] = ("BUILD_FAIL", "", -1)
                continue
            try:
                r = run_cmd([str(out_bin)], cwd=work, timeout=60)
            except subprocess.TimeoutExpired:
                record_fail(f"{mode}_run_timeout", "binary timed out")
                results[mode] = ("TIMEOUT", "", 124)
                continue
            if r.returncode != 0:
                record_fail(f"{mode}_run", r.stdout + "\n" + r.stderr)
            results[mode] = (r.stdout.strip(), r.stderr.strip(), r.returncode)
            if mode == "debug":
                debug_ok += 1
            else:
                release_ok += 1

        if results["debug"][0] != results["release"][0] or results["debug"][2] != results["release"][2]:
            record_fail(
                "debug_release_divergence",
                f"debug={results['debug']} release={results['release']}",
            )

        if cranelift is not None:
            cranelift_runs += 1
            env = os.environ.copy()
            env["ISURUS_CRANELIFT"] = str(cranelift)
            try:
                auto_run = run_cmd(
                    [str(isurus), "run", "--backend", "auto", "--no-manifest", str(src)],
                    cwd=work,
                    timeout=60,
                    env=env,
                )
                c99_run = run_cmd(
                    [str(isurus), "run", "--backend", "c99", "--no-manifest", str(src)],
                    cwd=work,
                    timeout=60,
                    env=env,
                )
            except subprocess.TimeoutExpired:
                record_fail("cranelift_auto_timeout", "auto or c99 backend timed out")
            else:
                if auto_run.returncode != c99_run.returncode or auto_run.stdout.strip() != c99_run.stdout.strip():
                    record_fail(
                        "cranelift_auto_divergence",
                        f"auto=(rc={auto_run.returncode},out={auto_run.stdout.strip()!r},err={auto_run.stderr.strip()[-800:]}) "
                        f"c99=(rc={c99_run.returncode},out={c99_run.stdout.strip()!r})",
                    )

        if active and results["release"][2] == 0:
            emit = run_cmd(
                [str(isurus), "emit-c", str(src)],
                cwd=work,
                timeout=60,
            )
            if emit.returncode != 0:
                record_fail("emit_c", emit.stdout + "\n" + emit.stderr)
            else:
                # `emit-c` prints generated C99 to stdout.
                emit_c = work / f"fuzz_{idx}.c"
                emit_c.write_text(emit.stdout, encoding="utf-8")
                for san in active:
                    sanitizer_runs += 1
                    ok, detail, rc = sanitize_c(args.cc, emit_c, san, work, REPO_ROOT)
                    if not ok:
                        record_fail(f"sanitizer_{san}", f"rc={rc}\n{detail}")

        if not args.keep_temp:
            shutil.rmtree(work, ignore_errors=True)

    summary = {
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "seed": args.seed,
        "iterations": args.iterations,
        "valid_programs_checked": checked,
        "debug_runs_ok": debug_ok,
        "release_runs_ok": release_ok,
        "sanitizer_runs": sanitizer_runs,
        "cranelift_auto_parity_runs": cranelift_runs,
        "sanitizers": active,
        "failures": len(failures),
    }
    (artifacts / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print("\nSummary:", json.dumps(summary), flush=True)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
