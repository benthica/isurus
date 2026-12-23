#!/usr/bin/env python3
"""Cross-language benchmark harness: Isurus vs C99 vs Rust.

Compiles and runs matched workloads (`hello`, `collatz`, `dot2d`, `str_concat`,
`str_len`), verifies identical stdout across all three languages, measures peak
RSS per run, and writes both a JSON results file and a concise Markdown report.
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
import tempfile
import time
from pathlib import Path
from typing import Any

try:
    import resource
except ImportError:  # pragma: no cover - non-POSIX fallback
    resource = None  # type: ignore[assignment]

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_WORKLOADS = ["hello", "collatz", "dot2d", "str_concat", "str_len"]
DEFAULT_ISURUS = str(REPO_ROOT / "target" / "release" / "isurus")
DEFAULT_SRC_DIR = REPO_ROOT / "bench" / "workloads"
DEFAULT_OUT_DIR = REPO_ROOT / "bench" / "out"

OPT_PROFILES: dict[str, dict[str, list[str]]] = {
    "O2": {
        "isurus": [],
        "c99": ["-O2"],
        "rust": ["-C", "opt-level=2"],
    },
    "O3": {
        "isurus": ["--release"],
        "c99": ["-O3", "-DNDEBUG"],
        "rust": ["-C", "opt-level=3"],
    },
}


def get_cmd_first_line(cmd: list[str]) -> str:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=10)
        text = (proc.stdout or proc.stderr or "").strip()
        return text.splitlines()[0] if text else "unknown"
    except Exception as exc:  # pragma: no cover - defensive
        return f"error: {exc}"


def get_cpu_model() -> str:
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.exists():
        for line in cpuinfo.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.lower().startswith("model name"):
                parts = line.split(":", 1)
                if len(parts) == 2:
                    return parts[1].strip()
    return platform.processor() or platform.machine() or "unknown"


def compile_workload(cmd: list[str], cwd: Path) -> tuple[bool, float, str]:
    t0 = time.perf_counter_ns()
    try:
        proc = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, check=False)
    except FileNotFoundError:
        # Missing toolchain (e.g. no `cc` on Windows): report as a failed compile,
        # never crash the whole benchmark.
        elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
        return False, elapsed_ms, f"toolchain not found: {cmd[0]}"
    elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        return False, elapsed_ms, err
    return True, elapsed_ms, ""


def _ru_maxrss_to_kib(ru_maxrss: int) -> float:
    # macOS reports ru_maxrss in bytes; Linux reports KiB.
    if sys.platform == "darwin":
        return ru_maxrss / 1024.0
    return float(ru_maxrss)


def run_binary(binary: Path, timeout_s: int) -> tuple[int, float, float | None, str, str]:
    """Run binary, returning (exit_code, elapsed_ms, max_rss_kib, stdout, stderr)."""
    if resource is None or not hasattr(os, "wait4"):
        t0 = time.perf_counter_ns()
        proc = subprocess.run([str(binary)], capture_output=True, text=True, check=False, timeout=timeout_s)
        elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
        return proc.returncode, elapsed_ms, None, proc.stdout.strip(), proc.stderr.strip()

    with tempfile.TemporaryFile(mode="w+b") as out_f, tempfile.TemporaryFile(mode="w+b") as err_f:
        t0 = time.perf_counter_ns()
        proc = subprocess.Popen([str(binary)], stdout=out_f, stderr=err_f)
        deadline = time.monotonic() + timeout_s
        while True:
            pid, status, rusage = os.wait4(proc.pid, os.WNOHANG)
            if pid != 0:
                break
            if time.monotonic() >= deadline:
                proc.kill()
                os.wait4(proc.pid, 0)
                raise subprocess.TimeoutExpired(str(binary), timeout_s)
            time.sleep(0.0005)
        elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
        rc = os.waitstatus_to_exitcode(status)
        max_rss_kib = round(_ru_maxrss_to_kib(rusage.ru_maxrss), 1)
        out_f.seek(0)
        err_f.seek(0)
        stdout = out_f.read().decode("utf-8", errors="replace").strip()
        stderr = err_f.read().decode("utf-8", errors="replace").strip()
        return rc, elapsed_ms, max_rss_kib, stdout, stderr


def summarize(samples: list[float], rss_samples: list[float]) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "runs_ms": [round(x, 3) for x in samples],
        "min_ms": round(min(samples), 3),
        "median_ms": round(statistics.median(samples), 3),
        "mean_ms": round(statistics.mean(samples), 3),
        "max_ms": round(max(samples), 3),
        "stdev_ms": round(statistics.stdev(samples), 3) if len(samples) > 1 else 0.0,
    }
    if rss_samples:
        summary["runs_rss_kib"] = [round(x, 1) for x in rss_samples]
        summary["peak_rss_kib"] = round(max(rss_samples), 1)
        summary["median_rss_kib"] = round(statistics.median(rss_samples), 1)
    return summary


def bench_language(
    lang: str,
    src: Path,
    out_bin: Path,
    compile_cmd: list[str],
    work_dir: Path,
    warmup: int,
    runs: int,
    timeout_s: int,
) -> dict[str, Any]:
    ok, compile_ms, compile_err = compile_workload(compile_cmd, work_dir)
    if not ok:
        return {
            "lang": lang,
            "source": str(src),
            "binary": str(out_bin),
            "compile_cmd": compile_cmd,
            "compile_ok": False,
            "compile_ms": round(compile_ms, 3),
            "compile_error": compile_err,
        }

    bin_bytes = out_bin.stat().st_size if out_bin.exists() else 0
    outputs: set[str] = set()
    exit_codes: set[int] = set()
    last_stderr = ""

    for _ in range(warmup):
        rc, _, _, out, err = run_binary(out_bin, timeout_s)
        outputs.add(out)
        exit_codes.add(rc)
        last_stderr = err
        if rc != 0:
            break

    samples: list[float] = []
    rss_samples: list[float] = []
    if all(rc == 0 for rc in exit_codes):
        for _ in range(runs):
            rc, elapsed_ms, max_rss_kib, out, err = run_binary(out_bin, timeout_s)
            outputs.add(out)
            exit_codes.add(rc)
            last_stderr = err
            if rc != 0:
                break
            samples.append(elapsed_ms)
            if max_rss_kib is not None:
                rss_samples.append(max_rss_kib)

    ok_run = len(samples) == runs and exit_codes == {0} and len(outputs) == 1
    result: dict[str, Any] = {
        "lang": lang,
        "source": str(src),
        "binary": str(out_bin),
        "compile_cmd": compile_cmd,
        "compile_ok": True,
        "compile_ms": round(compile_ms, 3),
        "binary_bytes": bin_bytes,
        "run_ok": ok_run,
        "exit_codes": sorted(exit_codes),
        "stdout": next(iter(outputs)) if len(outputs) == 1 else sorted(outputs),
        "stderr": last_stderr,
    }
    if samples:
        result.update(summarize(samples, rss_samples))
    return result


def ratio_or_none(num: float | None, den: float | None) -> float | None:
    if num is None or den is None or den <= 0:
        return None
    return round(num / den, 2)


def fmt_ms(val: float | None) -> str:
    return f"{val:.3f}" if val is not None else "n/a"


def fmt_ratio(val: float | None) -> str:
    return f"{val:.2f}x" if val is not None else "n/a"


def fmt_kb(val: int | None) -> str:
    if val is None:
        return "n/a"
    return f"{val / 1024.0:.1f} KiB"


def fmt_rss_kib(val: float | None) -> str:
    if val is None:
        return "n/a"
    return f"{val:.1f} KiB"


def format_isurus_label(version_line: str) -> str:
    parts = version_line.strip().split()
    if len(parts) >= 2 and parts[0].lower() == "isurus":
        return f"Isurus {parts[1]}"
    return "Isurus"


def render_markdown(data: dict[str, Any]) -> str:
    meta = data["meta"]
    opt = meta.get("opt", "O2")
    opt_flags = meta.get("opt_flags", OPT_PROFILES[opt])
    isurus_flag_str = " ".join(["build", *opt_flags["isurus"], "--no-manifest", "--no-cache"])
    c99_flag_str = " ".join([meta["compilers"]["c99"], "-std=c99", *opt_flags["c99"], "-Wall", "-Wextra"])
    rust_flag_str = " ".join([meta["compilers"]["rust"], *opt_flags["rust"]])
    isurus_label = format_isurus_label(meta["versions"].get("isurus", ""))
    lines: list[str] = [
        f"# Cross-Language Benchmark: {isurus_label} vs C99 vs Rust ({opt})",
        "",
        f"- **Date (UTC):** {meta['timestamp_utc']}",
        f"- **Host:** {meta['platform']} | CPU: {meta['cpu_model']} ({meta['cpu_count']} logical cores)",
        f"- **Config:** opt=`{opt}`, {meta['warmup']} warmup + {meta['runs']} timed runs per workload",
        f"- **Isurus:** `{meta['versions']['isurus']}` (`{meta['compilers']['isurus']} {isurus_flag_str}`)",
        f"- **C99:** `{meta['versions']['c99']}` (`{c99_flag_str}`)",
        f"- **Rust:** `{meta['versions']['rust']}` (`{rust_flag_str}`)",
        f"- **All Outputs Verified Identical:** {'PASS' if data['all_outputs_match'] else 'FAIL'}",
        "",
        "## Runtime Comparison (Median Wall-Clock, ms)",
        "",
        f"| Workload | Output | Match | {isurus_label} (ms) | C99 `-{opt}` (ms) | Rust `-{opt}` (ms) | Isurus / C99 | Isurus / Rust |",
        "| --- | --- | :---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for w in data["workloads"]:
        langs = w["languages"]
        i_ms = langs["isurus"].get("median_ms")
        c_ms = langs["c99"].get("median_ms")
        r_ms = langs["rust"].get("median_ms")
        out_str = str(w["expected_output"]) if w["outputs_match"] else "MISMATCH"
        match_str = "PASS" if w["outputs_match"] else "FAIL"
        lines.append(
            f"| `{w['name']}` | `{out_str}` | {match_str} "
            f"| {fmt_ms(i_ms)} | {fmt_ms(c_ms)} | {fmt_ms(r_ms)} "
            f"| {fmt_ratio(w['ratios']['isurus_vs_c99'])} | {fmt_ratio(w['ratios']['isurus_vs_rust'])} |"
        )

    lines.extend([
        "",
        "## Peak Memory (RSS), Compile Time & Binary Size",
        "",
        "| Workload | Isurus RSS | C99 RSS | Rust RSS | Isurus compile (ms) | C99 compile (ms) | Rust compile (ms) | Isurus size | C99 size | Rust size |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ])
    for w in data["workloads"]:
        langs = w["languages"]
        lines.append(
            f"| `{w['name']}` "
            f"| {fmt_rss_kib(langs['isurus'].get('peak_rss_kib'))} "
            f"| {fmt_rss_kib(langs['c99'].get('peak_rss_kib'))} "
            f"| {fmt_rss_kib(langs['rust'].get('peak_rss_kib'))} "
            f"| {fmt_ms(langs['isurus'].get('compile_ms'))} "
            f"| {fmt_ms(langs['c99'].get('compile_ms'))} "
            f"| {fmt_ms(langs['rust'].get('compile_ms'))} "
            f"| {fmt_kb(langs['isurus'].get('binary_bytes'))} "
            f"| {fmt_kb(langs['c99'].get('binary_bytes'))} "
            f"| {fmt_kb(langs['rust'].get('binary_bytes'))} |"
        )

    lines.extend([
        "",
        "## Spread (Min / Median / Max / Stdev, ms)",
        "",
        "| Workload | Language | Min | Median | Mean | Max | Stdev |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
    ])
    for w in data["workloads"]:
        for lang in ("isurus", "c99", "rust"):
            d = w["languages"][lang]
            lines.append(
                f"| `{w['name']}` | `{lang}` "
                f"| {fmt_ms(d.get('min_ms'))} | {fmt_ms(d.get('median_ms'))} "
                f"| {fmt_ms(d.get('mean_ms'))} | {fmt_ms(d.get('max_ms'))} "
                f"| {fmt_ms(d.get('stdev_ms'))} |"
            )

    lines.extend([
        "",
        "## Notes",
        "",
        f"- Workload sources are loaded from `{meta['src_dir']}` (`<name>.isr`, `<name>.c`, `<name>.rs`).",
        "- `str_len` constructs two heap strings (4096 bytes and 2048 bytes via repeated doubling) and sums `str_len`/`strlen`/`.len()` over 500,000 alternating iterations.",
        "- Timings are end-to-end process wall-clock times (`perf_counter_ns`), which include process startup for tiny workloads (`hello`).",
        "- Peak RSS is collected per child process via `os.wait4` (`ru_maxrss`, reported in KiB).",
        "- Isurus compiles use `--no-manifest --no-cache` so compile times reflect clean builds; `--opt O3` passes `--release` (`-O3 -DNDEBUG`) to Isurus, `-O3 -DNDEBUG` to C99, and `-C opt-level=3` to Rust.",
        "",
    ])
    return "\n".join(lines)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Benchmark Isurus vs C99 vs Rust.")
    parser.add_argument("--isurus", default=DEFAULT_ISURUS, help="Path to isurus compiler binary")
    parser.add_argument("--cc", default="cc", help="C99 compiler command")
    parser.add_argument("--rustc", default="rustc", help="Rust compiler command")
    parser.add_argument("--opt", choices=["O2", "O3"], default="O2", help="Optimization profile (O2 or O3/release)")
    parser.add_argument("--src-dir", default=str(DEFAULT_SRC_DIR), help="Directory with workload sources")
    parser.add_argument("--bin-dir", default=str(DEFAULT_OUT_DIR / "bin"), help="Directory for compiled binaries")
    parser.add_argument("--workloads", nargs="+", default=DEFAULT_WORKLOADS, help="Workload names to run")
    parser.add_argument("--warmup", type=int, default=1, help="Warmup runs per workload/language")
    parser.add_argument("--runs", type=int, default=5, help="Timed runs per workload/language")
    parser.add_argument("--timeout", type=int, default=120, help="Per-run timeout in seconds")
    parser.add_argument("--json", default=str(DEFAULT_OUT_DIR / "results.json"), help="JSON output path")
    parser.add_argument("--md", default=str(DEFAULT_OUT_DIR / "CROSS_LANG.md"), help="Markdown report output path")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    isurus_path = Path(args.isurus)
    src_dir = Path(args.src_dir)
    if not isurus_path.is_file():
        print(f"error: isurus binary not found: {isurus_path}", file=sys.stderr)
        return 1
    if not src_dir.is_dir():
        print(f"error: workload source directory not found: {src_dir}", file=sys.stderr)
        return 1

    bin_dir = Path(args.bin_dir)
    bin_dir.mkdir(parents=True, exist_ok=True)
    json_path = Path(args.json)
    md_path = Path(args.md)
    json_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.parent.mkdir(parents=True, exist_ok=True)

    opt_flags = OPT_PROFILES[args.opt]

    meta = {
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "platform": platform.platform(),
        "cpu_model": get_cpu_model(),
        "cpu_count": os.cpu_count(),
        "opt": args.opt,
        "opt_flags": opt_flags,
        "src_dir": str(src_dir),
        "warmup": args.warmup,
        "runs": args.runs,
        "timeout_s": args.timeout,
        "compilers": {
            "isurus": args.isurus,
            "c99": args.cc,
            "rust": args.rustc,
        },
        "versions": {
            "isurus": get_cmd_first_line([args.isurus, "--version"]),
            "c99": get_cmd_first_line([args.cc, "--version"]),
            "rust": get_cmd_first_line([args.rustc, "--version"]),
        },
    }

    workload_results: list[dict[str, Any]] = []
    all_outputs_match = True
    all_ok = True

    for name in args.workloads:
        print(f"=== Benchmarking: {name} ({args.opt}) ===", flush=True)
        isr_src = src_dir / f"{name}.isr"
        c_src = src_dir / f"{name}.c"
        rs_src = src_dir / f"{name}.rs"

        isr_bin = bin_dir / f"{name}_isurus"
        c_bin = bin_dir / f"{name}_c99"
        rs_bin = bin_dir / f"{name}_rust"

        langs = {
            "isurus": bench_language(
                "isurus",
                isr_src,
                isr_bin,
                [args.isurus, "build", *opt_flags["isurus"], "--no-manifest", "--no-cache", str(isr_src), "-o", str(isr_bin)],
                bin_dir,
                args.warmup,
                args.runs,
                args.timeout,
            ),
            "c99": bench_language(
                "c99",
                c_src,
                c_bin,
                [args.cc, "-std=c99", *opt_flags["c99"], "-Wall", "-Wextra", str(c_src), "-o", str(c_bin)],
                bin_dir,
                args.warmup,
                args.runs,
                args.timeout,
            ),
            "rust": bench_language(
                "rust",
                rs_src,
                rs_bin,
                [args.rustc, *opt_flags["rust"], str(rs_src), "-o", str(rs_bin)],
                bin_dir,
                args.warmup,
                args.runs,
                args.timeout,
            ),
        }

        for lang, res in langs.items():
            if not res.get("compile_ok") or not res.get("run_ok"):
                all_ok = False
            print(
                f"  {lang:6s} | compile={fmt_ms(res.get('compile_ms')):>8s} ms | "
                f"median={fmt_ms(res.get('median_ms')):>8s} ms | "
                f"rss={fmt_rss_kib(res.get('peak_rss_kib')):>10s} | out={res.get('stdout')!r}",
                flush=True,
            )

        stdouts = {langs[l].get("stdout") for l in ("isurus", "c99", "rust") if langs[l].get("run_ok")}
        outputs_match = all(langs[l].get("run_ok") for l in ("isurus", "c99", "rust")) and len(stdouts) == 1
        if not outputs_match:
            all_outputs_match = False
            print(f"  [MISMATCH] {name}: outputs={ {l: langs[l].get('stdout') for l in ('isurus', 'c99', 'rust')} }", flush=True)

        i_med = langs["isurus"].get("median_ms")
        c_med = langs["c99"].get("median_ms")
        r_med = langs["rust"].get("median_ms")

        workload_results.append({
            "name": name,
            "outputs_match": outputs_match,
            "expected_output": next(iter(stdouts)) if outputs_match else None,
            "ratios": {
                "isurus_vs_c99": ratio_or_none(i_med, c_med),
                "isurus_vs_rust": ratio_or_none(i_med, r_med),
                "rust_vs_c99": ratio_or_none(r_med, c_med),
            },
            "languages": langs,
        })

    payload: dict[str, Any] = {
        "meta": meta,
        "all_ok": all_ok,
        "all_outputs_match": all_outputs_match,
        "workloads": workload_results,
    }

    json_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown(payload), encoding="utf-8")
    print(f"\nWrote JSON: {json_path}")
    print(f"Wrote MD:   {md_path}")
    print(f"Overall:    {'PASS' if (all_ok and all_outputs_match) else 'FAIL'}")
    return 0 if (all_ok and all_outputs_match) else 1


if __name__ == "__main__":
    sys.exit(main())
