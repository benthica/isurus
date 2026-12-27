#!/usr/bin/env python3
"""Cross-language benchmark harness: Isurus vs configurable peer languages.

Compiles and runs matched workloads (by default `hello`, `collatz`, `dot2d`,
`str_concat`, `str_search`), verifies identical stdout across every enabled
language, measures peak RSS per run, and writes both a JSON results file and a
concise Markdown report.

Peer languages are configured via LANGUAGE_SPECS below and selected at runtime
with `--langs` (default: every language in LANGUAGE_SPECS). A language is only enabled when its
sources exist for a workload; missing sources are reported as `N/A` with a
reason rather than crashing the run.

Fairness rules, applied by default:
- Isurus' C backend is the same compiler as the C99 baseline (`--cc`).
- Every language targets the baseline CPU; `zig cc` would otherwise use the
  host's full instruction set.
- Isurus traps on integer overflow, so Rust is also built with overflow checks.
- Runs are interleaved across languages so machine drift hits all of them.
- Peak memory is sampled in a separate, untimed run.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import platform
import shlex
import statistics
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_WORKLOADS = ["hello", "collatz", "dot2d", "str_concat", "str_search"]
DEFAULT_ISURUS = str(
    REPO_ROOT / "target" / "release" / ("isurus.exe" if os.name == "nt" else "isurus")
)
DEFAULT_SRC_DIR = REPO_ROOT / "bench" / "workloads"
DEFAULT_OUT_DIR = REPO_ROOT / "bench" / "out"


def split_cmd(command: str) -> list[str]:
    """Split a compiler command such as `zig cc`, keeping real paths intact."""
    if Path(command).is_file():
        return [command]
    return shlex.split(command, posix=os.name != "nt")


def is_zig(command: str) -> bool:
    return Path(split_cmd(command)[0]).stem.lower() == "zig"


def cpu_flags(command: str) -> list[str]:
    """`zig cc` targets the host CPU by default; every other compiler here does not."""
    return ["-mcpu=baseline"] if is_zig(command) else []


def isurus_env(cc: str) -> dict[str, str]:
    """Make Isurus compile its C with the same compiler and CPU target as C99."""
    env = {**os.environ, "CC": split_cmd(cc)[0]}
    flags = [*env.get("ISURUS_CC_FLAGS", "").split(), *cpu_flags(cc)]
    if flags:
        env["ISURUS_CC_FLAGS"] = " ".join(flags)
    return env


@dataclass(frozen=True)
class LanguageSpec:
    """Declarative recipe for compiling and labelling one benchmark language."""

    ext: str
    compiler_arg: str  # CLI attribute for the compiler binary, e.g. "go"
    default_compiler: str
    version_flag: str
    compile_args: Any  # callable(args, opt) -> list[str]
    binary_suffix: str = ""
    compile_order: str = "flags_src_out"  # or "flags_out_src" (go build)

    def compile_cmd(self, args: argparse.Namespace, opt: str, src: Path, out_bin: Path) -> list[str]:
        compiler = getattr(args, self.compiler_arg)
        extra = self.compile_args(args, opt) if callable(self.compile_args) else self.compile_args[opt]
        if self.compile_order == "flags_out_src":
            return [*split_cmd(compiler), *extra, str(out_bin), str(src)]
        return [*split_cmd(compiler), *extra, str(src), "-o", str(out_bin)]

    def binary_name(self, workload: str) -> str:
        name = f"{workload}_{self.binary_suffix}"
        return f"{name}.exe" if os.name == "nt" else name


def _isurus_compile_args(args: argparse.Namespace, opt: str) -> list[str]:
    flags = OPT_PROFILES[opt]["isurus"]
    return ["build", *flags, "--no-manifest", "--no-cache"]


def _go_compile_args(_args: argparse.Namespace, opt: str) -> list[str]:
    # Go uses `go build [flags] -o <bin> <src>`.
    return ["build", *OPT_PROFILES[opt]["go"], "-o"]


def _rust_compile_args(_args: argparse.Namespace, opt: str) -> list[str]:
    return OPT_PROFILES[opt]["rust"]


def _rust_checked_compile_args(_args: argparse.Namespace, opt: str) -> list[str]:
    return [*OPT_PROFILES[opt]["rust"], "-C", "overflow-checks=on"]


def _c99_compile_args(args: argparse.Namespace, opt: str) -> list[str]:
    return ["-std=c99", *OPT_PROFILES[opt]["c99"], "-Wall", "-Wextra", *cpu_flags(args.cc)]


def _cxx_compile_args(args: argparse.Namespace, opt: str) -> list[str]:
    return ["-std=c++17", *OPT_PROFILES[opt]["cxx"], "-Wall", "-Wextra", *cpu_flags(args.cxx)]


LANGUAGE_SPECS: dict[str, LanguageSpec] = {
    "isurus": LanguageSpec(
        ext="isr",
        compiler_arg="isurus",
        default_compiler=DEFAULT_ISURUS,
        version_flag="--version",
        compile_args=_isurus_compile_args,
        binary_suffix="isurus",
    ),
    "c99": LanguageSpec(
        ext="c",
        compiler_arg="cc",
        default_compiler="cc",
        version_flag="--version",
        compile_args=_c99_compile_args,
        binary_suffix="c99",
    ),
    "rust": LanguageSpec(
        ext="rs",
        compiler_arg="rustc",
        default_compiler="rustc",
        version_flag="--version",
        compile_args=_rust_compile_args,
        binary_suffix="rust",
    ),
    "rust-checked": LanguageSpec(
        ext="rs",
        compiler_arg="rustc",
        default_compiler="rustc",
        version_flag="--version",
        compile_args=_rust_checked_compile_args,
        binary_suffix="rust_checked",
    ),
    "go": LanguageSpec(
        ext="go",
        compiler_arg="go",
        default_compiler="go",
        version_flag="version",
        compile_args=_go_compile_args,
        binary_suffix="go",
        compile_order="flags_out_src",
    ),
    "cxx": LanguageSpec(
        ext="cpp",
        compiler_arg="cxx",
        default_compiler="c++",
        version_flag="--version",
        compile_args=_cxx_compile_args,
        binary_suffix="cxx",
    ),
}

LANG_LABELS = {
    "isurus": "Isurus",
    "c99": "C99",
    "rust": "Rust",
    "rust-checked": "Rust (overflow checks)",
    "go": "Go",
    "cxx": "C++",
}
DEFAULT_LANGS = list(LANGUAGE_SPECS)

OPT_PROFILES: dict[str, dict[str, list[str]]] = {
    "O2": {
        "isurus": [],
        "c99": ["-O2"],
        "rust": ["-C", "opt-level=2"],
        "go": [],
        "cxx": ["-O2"],
    },
    "O3": {
        "isurus": ["--release"],
        "c99": ["-O3", "-DNDEBUG"],
        "rust": ["-C", "opt-level=3"],
        "go": [],
        "cxx": ["-O3", "-DNDEBUG"],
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


def compile_workload(cmd: list[str], cwd: Path, env: dict[str, str] | None = None) -> tuple[bool, float, str]:
    t0 = time.perf_counter_ns()
    try:
        proc = subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True, check=False)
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


def run_binary(binary: Path, timeout_s: int) -> tuple[int, float, str, str]:
    """Run binary, returning (exit_code, elapsed_ms, stdout, stderr)."""
    t0 = time.perf_counter_ns()
    proc = subprocess.run([str(binary)], capture_output=True, text=True, check=False, timeout=timeout_s)
    elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
    return proc.returncode, elapsed_ms, proc.stdout.strip(), proc.stderr.strip()


def _windows_peak_kib(proc: subprocess.Popen[bytes]) -> float | None:
    import ctypes
    from ctypes import wintypes

    class Counters(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("PageFaultCount", wintypes.DWORD),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
        ]

    counters = Counters()
    counters.cb = ctypes.sizeof(counters)
    query = ctypes.WinDLL("kernel32").K32GetProcessMemoryInfo
    query.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD]
    # The counters stay readable after exit while Popen holds the handle.
    if not query(int(proc._handle), ctypes.byref(counters), counters.cb):  # type: ignore[attr-defined]
        return None
    return counters.PeakWorkingSetSize / 1024.0


def _linux_hwm_kib(pid: int) -> float | None:
    try:
        status = Path(f"/proc/{pid}/status").read_text(encoding="ascii", errors="ignore")
    except OSError:
        return None
    for line in status.splitlines():
        if line.startswith("VmHWM:"):
            return float(line.split()[1])
    return None


def measure_peak_kib(cmd: list[str], timeout_s: int) -> float | None:
    """Peak resident memory of one untimed run, or None where unsupported.

    Linux `ru_maxrss` is not used: it survives `exec`, so small programs would
    report this Python process's memory instead of their own. `VmHWM` belongs
    to the new program image. It is polled, so growth in the last millisecond
    before exit can be missed.
    """
    if os.name != "nt" and not sys.platform.startswith("linux"):
        return None
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if os.name == "nt":
            proc.wait(timeout=timeout_s)
            return _windows_peak_kib(proc)
        own_image = os.path.realpath(cmd[0])
        deadline = time.monotonic() + timeout_s
        peak: float | None = None
        while proc.poll() is None:
            if time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired(cmd, timeout_s)
            try:
                execed = os.readlink(f"/proc/{proc.pid}/exe") == own_image
            except OSError:
                execed = False
            if execed:
                peak = _linux_hwm_kib(proc.pid) or peak
            time.sleep(0.001)
        return peak
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def summarize(samples: list[float]) -> dict[str, Any]:
    return {
        "runs_ms": [round(x, 3) for x in samples],
        "min_ms": round(min(samples), 3),
        "median_ms": round(statistics.median(samples), 3),
        "mean_ms": round(statistics.mean(samples), 3),
        "max_ms": round(max(samples), 3),
        "stdev_ms": round(statistics.stdev(samples), 3) if len(samples) > 1 else 0.0,
    }


def compile_language(
    lang: str,
    src: Path,
    out_bin: Path,
    compile_cmd: list[str],
    work_dir: Path,
    env: dict[str, str] | None,
) -> dict[str, Any]:
    # A leftover binary from an earlier run must never stand in for a failed compile.
    out_bin.unlink(missing_ok=True)
    ok, compile_ms, compile_err = compile_workload(compile_cmd, work_dir, env)
    if ok and not out_bin.is_file():
        ok = False
        compile_err = (
            f"compiler exited 0 but did not produce {out_bin}; "
            "check that the C/C++ compiler supports GCC-style -o (e.g. clang or MinGW on Windows)"
        )
    result: dict[str, Any] = {
        "lang": lang,
        "source": str(src),
        "binary": str(out_bin),
        "compile_cmd": compile_cmd,
        "compile_ok": ok,
        "compile_ms": round(compile_ms, 3),
    }
    if ok:
        result["binary_bytes"] = out_bin.stat().st_size
    else:
        result["compile_error"] = compile_err
    return result


def run_interleaved(languages: dict[str, dict[str, Any]], warmup: int, runs: int, timeout_s: int) -> None:
    """Time every compiled language round-robin and record results in place."""
    active = [l for l, res in languages.items() if res["compile_ok"]]
    samples: dict[str, list[float]] = {l: [] for l in active}
    outputs: dict[str, set[str]] = {l: set() for l in active}
    exit_codes: dict[str, set[int]] = {l: set() for l in active}
    stderr: dict[str, str] = {}

    for round_no in range(warmup + runs):
        # Rotate the starting language so no one always runs first.
        shift = round_no % len(active) if active else 0
        for lang in active[shift:] + active[:shift]:
            if exit_codes[lang] - {0}:
                continue
            rc, elapsed_ms, out, err = run_binary(Path(languages[lang]["binary"]), timeout_s)
            outputs[lang].add(out)
            exit_codes[lang].add(rc)
            stderr[lang] = err
            if round_no >= warmup and rc == 0:
                samples[lang].append(elapsed_ms)

    for lang in active:
        res = languages[lang]
        run_ok = len(samples[lang]) == runs and exit_codes[lang] == {0} and len(outputs[lang]) == 1
        res["run_ok"] = run_ok
        res["exit_codes"] = sorted(exit_codes[lang])
        res["stdout"] = next(iter(outputs[lang])) if len(outputs[lang]) == 1 else sorted(outputs[lang])
        res["stderr"] = stderr.get(lang, "")
        if samples[lang]:
            res.update(summarize(samples[lang]))
        if run_ok:
            peak = measure_peak_kib([res["binary"]], timeout_s)
            if peak is not None:
                res["peak_rss_kib"] = round(peak, 1)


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


def compile_flags_str(lang: str, meta: dict[str, Any]) -> str:
    """Human-readable compile command (without paths) for the Markdown report."""
    compiler = " ".join([Path(split_cmd(meta["compilers"][lang])[0]).stem, *split_cmd(meta["compilers"][lang])[1:]])
    return " ".join([compiler, *meta["compile_args"][lang]])


def render_markdown(data: dict[str, Any]) -> str:
    meta = data["meta"]
    langs: list[str] = meta["langs"]
    opt = meta.get("opt", "O2")
    isurus_label = format_isurus_label(meta["versions"].get("isurus", "")) if "isurus" in langs else "Isurus"

    lines: list[str] = [
        f"# Cross-Language Benchmark: {isurus_label} vs {' vs '.join(LANG_LABELS[l] for l in langs if l not in ('isurus', 'rust-checked'))} ({opt})",
        "",
        f"- **Date (UTC):** {meta['timestamp_utc']}",
        f"- **Host:** {meta['platform']} | CPU: {meta['cpu_model']} ({meta['cpu_count']} logical cores)",
        f"- **Config:** opt=`{opt}`, {meta['warmup']} warmup + {meta['runs']} timed runs per workload",
        f"- **All Outputs Verified Identical:** {'PASS' if data['all_outputs_match'] else 'FAIL'}",
        "",
    ]
    for lang in langs:
        lines.append(f"- **{LANG_LABELS[lang]}:** `{meta['versions'][lang]}` (`{compile_flags_str(lang, meta)}`)")
    if meta.get("isurus_cc"):
        lines.append(f"- **Isurus C backend:** `{meta['isurus_cc']}`")
    lines.append("")

    runtime_cols = [f"{LANG_LABELS[l]} (ms)" for l in langs]
    ratio_cols = [f"Isurus / {LANG_LABELS[l]}" for l in langs if l != "isurus"]
    lines.extend([
        "## Runtime Comparison (Median Wall-Clock, ms)",
        "",
        "| Workload | Output | Match | " + " | ".join(runtime_cols + ratio_cols) + " |",
        "| --- | --- | :---: | " + " | ".join(["---:"] * (len(runtime_cols) + len(ratio_cols))) + " |",
    ])
    for w in data["workloads"]:
        w_langs = {l: w["languages"].get(l, {}) for l in langs}
        out_str = str(w["expected_output"]) if w["outputs_match"] else "MISMATCH"
        match_str = "PASS" if w["outputs_match"] else "FAIL"
        cells = [fmt_ms(w_langs[l].get("median_ms")) for l in langs]
        cells += [fmt_ratio(w["ratios"].get(f"isurus_vs_{l}")) for l in langs if l != "isurus"]
        lines.append(f"| `{w['name']}` | `{out_str}` | {match_str} | " + " | ".join(cells) + " |")

    lines.extend([
        "",
        "## Peak Memory, Compile Time & Binary Size",
        "",
        "| Workload | " + " | ".join([f"{LANG_LABELS[l]} peak" for l in langs]) + " | "
        + " | ".join([f"{LANG_LABELS[l]} compile (ms)" for l in langs]) + " | "
        + " | ".join([f"{LANG_LABELS[l]} size" for l in langs]) + " |",
        "| --- | " + " | ".join(["---:"] * (3 * len(langs))) + " |",
    ])
    for w in data["workloads"]:
        w_langs = {l: w["languages"].get(l, {}) for l in langs}
        cells = [fmt_rss_kib(w_langs[l].get("peak_rss_kib")) for l in langs]
        cells += [fmt_ms(w_langs[l].get("compile_ms")) for l in langs]
        cells += [fmt_kb(w_langs[l].get("binary_bytes")) for l in langs]
        lines.append(f"| `{w['name']}` | " + " | ".join(cells) + " |")

    lines.extend([
        "",
        "## Spread (Min / Median / Max / Stdev, ms)",
        "",
        "| Workload | Language | Min | Median | Mean | Max | Stdev |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
    ])
    for w in data["workloads"]:
        for lang in langs:
            d = w["languages"].get(lang, {})
            lines.append(
                f"| `{w['name']}` | {LANG_LABELS[lang]} "
                f"| {fmt_ms(d.get('min_ms'))} | {fmt_ms(d.get('median_ms'))} "
                f"| {fmt_ms(d.get('mean_ms'))} | {fmt_ms(d.get('max_ms'))} "
                f"| {fmt_ms(d.get('stdev_ms'))} |"
            )

    notes = [
        "",
        "## Notes",
        "",
        "- Below 1.00x means Isurus was faster. Differences smaller than the spread below are noise.",
        "- Isurus traps on integer overflow. C, C++, Go and default Rust do not check it, so `Rust (overflow checks)` is the like-for-like Rust column for integer loops.",
        "- Every language uses its own idiomatic growable string for `str_concat` (`strings.Builder` in Go, `std::string` in C++, a doubling buffer in C) and its standard substring search for `str_search`.",
        "- `hello` measures process startup only. It is not a language speed result.",
        "- Times are whole-process wall-clock. Languages run in rotation within each round, so machine drift affects all of them.",
        "- Peak memory comes from a separate untimed run: `VmHWM` on Linux, `PeakWorkingSetSize` on Windows, `n/a` elsewhere.",
        "- This is one machine under normal desktop or server conditions. Rerun it on yours before relying on small differences.",
        "- Compile time is one sample per workload. Isurus uses `--no-manifest --no-cache`, but Go, Zig and the Isurus runtime object keep their own caches, so do not rank compilers by it.",
    ]
    if any(w["skipped"] or any("compile_error" in res for res in w["languages"].values())
           for w in data["workloads"]):
        notes.append("- `n/a` marks a language whose source or toolchain was unavailable in this run; see the JSON for reasons.")
    notes += ["", "## Reproduce", "", "```sh", meta["command"], "```"]
    lines.extend(notes)
    lines.append("")
    return "\n".join(lines)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Benchmark Isurus vs configurable peer languages.")
    parser.add_argument("--isurus", default=DEFAULT_ISURUS, help="Path to isurus compiler binary")
    parser.add_argument("--cc", default="cc", help="C99 compiler command, also used as Isurus' C backend (e.g. 'zig cc')")
    parser.add_argument("--cxx", default="c++", help="C++ compiler command")
    parser.add_argument("--rustc", default="rustc", help="Rust compiler command")
    parser.add_argument("--go", default="go", help="Go toolchain command")
    parser.add_argument(
        "--langs",
        nargs="+",
        default=DEFAULT_LANGS,
        choices=sorted(LANGUAGE_SPECS.keys()),
        help="Languages to benchmark (default: all)",
    )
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
    langs = list(dict.fromkeys(args.langs))  # preserve order, deduplicate
    src_dir = Path(args.src_dir)
    if "isurus" in langs and not Path(args.isurus).is_file():
        print(f"error: isurus binary not found: {args.isurus}", file=sys.stderr)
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
    compilers = {l: getattr(args, LANGUAGE_SPECS[l].compiler_arg) for l in langs}
    versions = {
        l: get_cmd_first_line([*split_cmd(compilers[l]), LANGUAGE_SPECS[l].version_flag])
        for l in langs
    }

    meta = {
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "platform": platform.platform(),
        "cpu_model": get_cpu_model(),
        "cpu_count": os.cpu_count(),
        "opt": args.opt,
        "opt_flags": opt_flags,
        "langs": langs,
        "src_dir": str(src_dir),
        "warmup": args.warmup,
        "runs": args.runs,
        "timeout_s": args.timeout,
        "compilers": compilers,
        "versions": versions,
        "command": shlex.join(["python3", "bench/cross_lang_bench.py", *sys.argv[1:]]),
        "compile_args": {
            l: [a for a in LANGUAGE_SPECS[l].compile_args(args, args.opt) if a != "-o"] for l in langs
        },
    }
    env = None
    if "isurus" in langs:
        env = isurus_env(args.cc)
        meta["isurus_cc"] = " ".join([args.cc, *cpu_flags(args.cc)])

    workload_results: list[dict[str, Any]] = []
    all_outputs_match = True
    all_ok = True

    for name in args.workloads:
        print(f"=== Benchmarking: {name} ({args.opt}) ===", flush=True)
        languages: dict[str, dict[str, Any]] = {}
        skipped: dict[str, str] = {}

        for lang in langs:
            spec = LANGUAGE_SPECS[lang]
            src = src_dir / f"{name}.{spec.ext}"
            out_bin = bin_dir / spec.binary_name(name)
            if not src.is_file():
                skipped[lang] = f"source not found: {src}"
                continue
            compile_cmd = spec.compile_cmd(args, args.opt, src, out_bin)
            languages[lang] = compile_language(
                lang, src, out_bin, compile_cmd, bin_dir, env if lang == "isurus" else None,
            )
        run_interleaved(languages, args.warmup, args.runs, args.timeout)

        for lang, res in languages.items():
            if not res.get("compile_ok") or not res.get("run_ok"):
                all_ok = False
            print(
                f"  {lang:12s} | compile={fmt_ms(res.get('compile_ms')):>8s} ms | "
                f"median={fmt_ms(res.get('median_ms')):>8s} ms | "
                f"rss={fmt_rss_kib(res.get('peak_rss_kib')):>10s} | "
                f"{res.get('compile_error') or 'out=' + repr(res.get('stdout'))}",
                flush=True,
            )
        for lang, reason in skipped.items():
            print(f"  {lang:12s} | N/A ({reason})", flush=True)

        runnable = [l for l in langs if languages.get(l, {}).get("run_ok")]
        stdouts = {languages[l]["stdout"] for l in runnable}
        outputs_match = len(runnable) == len(langs) and len(stdouts) == 1
        if not outputs_match:
            all_outputs_match = False
            print(f"  [MISMATCH/INCOMPLETE] {name}: outputs={ {l: languages.get(l, {}).get('stdout', 'N/A') for l in langs} }", flush=True)

        i_med = languages.get("isurus", {}).get("median_ms")
        ratios: dict[str, float | None] = {}
        for lang in langs:
            if lang != "isurus":
                ratios[f"isurus_vs_{lang}"] = ratio_or_none(i_med, languages.get(lang, {}).get("median_ms"))
        for lang in langs:
            if lang != "isurus":
                ratios[f"{lang}_vs_c99"] = ratio_or_none(
                    languages.get(lang, {}).get("median_ms"),
                    languages.get("c99", {}).get("median_ms"),
                )

        workload_results.append({
            "name": name,
            "outputs_match": outputs_match,
            "expected_output": next(iter(stdouts)) if outputs_match else None,
            "skipped": skipped,
            "ratios": ratios,
            "languages": languages,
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
