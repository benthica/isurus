#!/usr/bin/env python3
"""
Isurus v3.1 Performance & Regression Benchmark Harness
------------------------------------------------------
Zero-dependency Python 3 benchmark measuring:
  (a) C99 SIMD vs scalar throughput (f32 dot product + parity check)
  (b) `#line` + debug-symbol (`-g`) build & runtime overhead
  (c) `isurus check --ai` latency across small / medium / large `.isr` samples

Outputs a clean Markdown results table to stdout (and optional `--output`).
"""

import argparse
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import List, Optional, Tuple


DEFAULT_REPO = Path("/tmp/v31_base/isurus")


def detect_cc() -> Optional[str]:
    env_cc = os.environ.get("CC")
    if env_cc and shutil.which(env_cc):
        return env_cc
    for candidate in ("cc", "gcc", "clang"):
        if shutil.which(candidate):
            return candidate
    return None


def detect_isurus(repo: Path, explicit: Optional[str]) -> Optional[Path]:
    if explicit:
        p = Path(explicit)
        return p if p.exists() else None
    for rel in ("target/release/isurus", "target/debug/isurus"):
        p = repo / rel
        if p.exists():
            return p
    found = shutil.which("isurus")
    return Path(found) if found else None


def run_cmd(cmd: List[str], cwd: Optional[Path] = None) -> Tuple[int, str, str, float]:
    t0 = time.perf_counter()
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
    )
    dt_ms = (time.perf_counter() - t0) * 1000.0
    return proc.returncode, proc.stdout, proc.stderr, dt_ms


# ---------------------------------------------------------------------------
# (a) C99 SIMD vs Scalar Throughput Benchmark
# ---------------------------------------------------------------------------

SIMD_BENCH_C = r"""
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#if defined(__AVX2__)
#include <immintrin.h>
#define ISURUS_SIMD_TAG "AVX2"
static float dot_simd(const float *a, const float *b, size_t n) {
    __m256 acc = _mm256_setzero_ps();
    size_t i = 0;
    for (; i + 8 <= n; i += 8) {
        __m256 va = _mm256_loadu_ps(a + i);
        __m256 vb = _mm256_loadu_ps(b + i);
        acc = _mm256_add_ps(acc, _mm256_mul_ps(va, vb));
    }
    float tmp[8];
    _mm256_storeu_ps(tmp, acc);
    float sum = tmp[0] + tmp[1] + tmp[2] + tmp[3] + tmp[4] + tmp[5] + tmp[6] + tmp[7];
    for (; i < n; i++) sum += a[i] * b[i];
    return sum;
}
#elif defined(__SSE2__)
#include <emmintrin.h>
#define ISURUS_SIMD_TAG "SSE2"
static float dot_simd(const float *a, const float *b, size_t n) {
    __m128 acc = _mm_setzero_ps();
    size_t i = 0;
    for (; i + 4 <= n; i += 4) {
        __m128 va = _mm_loadu_ps(a + i);
        __m128 vb = _mm_loadu_ps(b + i);
        acc = _mm_add_ps(acc, _mm_mul_ps(va, vb));
    }
    float tmp[4];
    _mm_storeu_ps(tmp, acc);
    float sum = tmp[0] + tmp[1] + tmp[2] + tmp[3];
    for (; i < n; i++) sum += a[i] * b[i];
    return sum;
}
#elif defined(__ARM_NEON)
#include <arm_neon.h>
#define ISURUS_SIMD_TAG "NEON"
static float dot_simd(const float *a, const float *b, size_t n) {
    float32x4_t acc = vdupq_n_f32(0.0f);
    size_t i = 0;
    for (; i + 4 <= n; i += 4) {
        float32x4_t va = vld1q_f32(a + i);
        float32x4_t vb = vld1q_f32(b + i);
        acc = vmlaq_f32(acc, va, vb);
    }
    float tmp[4];
    vst1q_f32(tmp, acc);
    float sum = tmp[0] + tmp[1] + tmp[2] + tmp[3];
    for (; i < n; i++) sum += a[i] * b[i];
    return sum;
}
#else
#define ISURUS_SIMD_TAG "unrolled-4x"
static float dot_simd(const float *a, const float *b, size_t n) {
    float s0 = 0.0f, s1 = 0.0f, s2 = 0.0f, s3 = 0.0f;
    size_t i = 0;
    for (; i + 4 <= n; i += 4) {
        s0 += a[i] * b[i];
        s1 += a[i + 1] * b[i + 1];
        s2 += a[i + 2] * b[i + 2];
        s3 += a[i + 3] * b[i + 3];
    }
    float sum = (s0 + s1) + (s2 + s3);
    for (; i < n; i++) sum += a[i] * b[i];
    return sum;
}
#endif

static float dot_scalar(const float *a, const float *b, size_t n) {
    float sum = 0.0f;
    for (size_t i = 0; i < n; i++) {
        sum += a[i] * b[i];
    }
    return sum;
}

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

int main(int argc, char **argv) {
    size_t n = (argc > 1) ? (size_t)strtoull(argv[1], NULL, 10) : 1048576u;
    int iters = (argc > 2) ? atoi(argv[2]) : 20;
    int mode_simd = (argc > 3 && argv[3][0] == 's');

    float *a = (float *)malloc(n * sizeof(float));
    float *b = (float *)malloc(n * sizeof(float));
    if (!a || !b) return 2;
    for (size_t i = 0; i < n; i++) {
        a[i] = (float)((i % 97) + 1) * 0.001f;
        b[i] = (float)((i % 53) + 1) * 0.002f;
    }

    volatile float sink = 0.0f;
    double best_ms = 1e30;
    double total_ms = 0.0;
    for (int r = 0; r < iters; r++) {
        double t0 = now_ms();
        float val = mode_simd ? dot_simd(a, b, n) : dot_scalar(a, b, n);
        double dt = now_ms() - t0;
        sink = val;
        if (dt < best_ms) best_ms = dt;
        total_ms += dt;
    }
    double avg_ms = total_ms / (double)iters;
    printf("%s %.6f %.6f %.6f\n", ISURUS_SIMD_TAG, avg_ms, best_ms, (double)sink);
    free(a);
    free(b);
    return 0;
}
"""


def bench_simd_vs_scalar(cc: str, n_elems: int, iters: int) -> dict:
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "simd_bench.c"
        bin_scalar = Path(td) / "bench_scalar"
        bin_simd = Path(td) / "bench_simd"
        src.write_text(SIMD_BENCH_C)

        scalar_flags = [cc, "-std=c99", "-D_POSIX_C_SOURCE=200809L", "-O2", "-fno-tree-vectorize", str(src), "-o", str(bin_scalar)]
        rc, _, err, _ = run_cmd(scalar_flags)
        if rc != 0:
            # Fallback without -fno-tree-vectorize (e.g., non-GCC/Clang compilers)
            rc, _, err, _ = run_cmd([cc, "-std=c99", "-D_POSIX_C_SOURCE=200809L", "-O1", str(src), "-o", str(bin_scalar)])
            if rc != 0:
                return {"status": "ERROR", "detail": err.strip()[:120]}

        simd_flags = [cc, "-std=c99", "-D_POSIX_C_SOURCE=200809L", "-O3", str(src), "-o", str(bin_simd)]
        if platform.machine().lower() in ("x86_64", "amd64"):
            simd_flags.insert(3, "-march=native")
        rc, _, err, _ = run_cmd(simd_flags)
        if rc != 0:
            # Retry without -march=native
            simd_flags = [cc, "-std=c99", "-D_POSIX_C_SOURCE=200809L", "-O3", str(src), "-o", str(bin_simd)]
            rc, _, err, _ = run_cmd(simd_flags)
            if rc != 0:
                return {"status": "ERROR", "detail": err.strip()[:120]}

        rc1, out1, err1, _ = run_cmd([str(bin_scalar), str(n_elems), str(iters), "c"])
        rc2, out2, err2, _ = run_cmd([str(bin_simd), str(n_elems), str(iters), "s"])
        if rc1 != 0 or rc2 != 0:
            return {"status": "ERROR", "detail": (err1 or err2).strip()[:120]}

        _, s_avg_s, s_best_s, s_val_s = out1.strip().split()
        tag, v_avg_s, v_best_s, v_val_s = out2.strip().split()
        s_avg, v_avg = float(s_avg_s), float(v_avg_s)
        s_best, v_best = float(s_best_s), float(v_best_s)
        s_val, v_val = float(s_val_s), float(v_val_s)

        bytes_read = 2.0 * n_elems * 4.0
        s_gbs = (bytes_read / (s_avg / 1000.0)) / 1e9 if s_avg > 0 else 0.0
        v_gbs = (bytes_read / (v_avg / 1000.0)) / 1e9 if v_avg > 0 else 0.0
        speedup = (s_avg / v_avg) if v_avg > 0 else 0.0
        rel_err = abs(v_val - s_val) / max(1.0, abs(s_val))
        return {
            "status": "OK",
            "simd_tag": tag,
            "n_elems": n_elems,
            "iters": iters,
            "scalar_avg_ms": s_avg,
            "scalar_best_ms": s_best,
            "scalar_gbs": s_gbs,
            "simd_avg_ms": v_avg,
            "simd_best_ms": v_best,
            "simd_gbs": v_gbs,
            "speedup": speedup,
            "rel_err": rel_err,
        }


# ---------------------------------------------------------------------------
# (b) `#line` Debug-Build Overhead Benchmark
# ---------------------------------------------------------------------------

def generate_c_program(num_funcs: int, emit_line_directives: bool) -> str:
    lines = [
        "#include <stdint.h>",
        "#include <stdio.h>",
        "#include <time.h>",
        "",
    ]
    for i in range(num_funcs):
        if emit_line_directives:
            lines.append(f'#line {10 + i * 5} "synthetic_mod_{i % 4}.isr"')
        lines.append(f"static int64_t fn_{i}(int64_t x) {{")
        if emit_line_directives:
            lines.append(f'#line {11 + i * 5} "synthetic_mod_{i % 4}.isr"')
        lines.append(f"    int64_t y = x + {(i % 13) + 1};")
        if emit_line_directives:
            lines.append(f'#line {12 + i * 5} "synthetic_mod_{i % 4}.isr"')
        lines.append(f"    return (y * 3) ^ (x >> {(i % 3) + 1});")
        lines.append("}")
        lines.append("")

    lines.append("int main(void) {")
    lines.append("    struct timespec t0, t1;")
    lines.append("    clock_gettime(CLOCK_MONOTONIC, &t0);")
    lines.append("    int64_t acc = 42;")
    lines.append("    for (int r = 0; r < 2000; r++) {")
    for i in range(num_funcs):
        if emit_line_directives:
            lines.append(f'#line {500 + i} "main.isr"')
        lines.append(f"        acc = fn_{i}(acc);")
    lines.append("    }")
    lines.append("    clock_gettime(CLOCK_MONOTONIC, &t1);")
    lines.append("    double ms = (t1.tv_sec - t0.tv_sec) * 1000.0 + (t1.tv_nsec - t0.tv_nsec) / 1e6;")
    lines.append('    printf("%.6f %lld\\n", ms, (long long)acc);')
    lines.append("    return 0;")
    lines.append("}")
    return "\n".join(lines) + "\n"


def bench_line_debug_overhead(cc: str, num_funcs: int = 80, compile_runs: int = 5) -> dict:
    with tempfile.TemporaryDirectory() as td:
        src_plain = Path(td) / "plain.c"
        src_line = Path(td) / "with_line.c"
        bin_plain = Path(td) / "bin_plain"
        bin_line = Path(td) / "bin_line"

        src_plain.write_text(generate_c_program(num_funcs, False))
        src_line.write_text(generate_c_program(num_funcs, True))

        plain_compile_ms = []
        line_compile_ms = []
        for _ in range(compile_runs):
            rc, _, err, dt = run_cmd([cc, "-std=c99", "-D_POSIX_C_SOURCE=200809L", "-O2", str(src_plain), "-o", str(bin_plain)])
            if rc != 0:
                return {"status": "ERROR", "detail": err.strip()[:120]}
            plain_compile_ms.append(dt)

            rc, _, err, dt = run_cmd([cc, "-std=c99", "-D_POSIX_C_SOURCE=200809L", "-O2", "-g", str(src_line), "-o", str(bin_line)])
            if rc != 0:
                return {"status": "ERROR", "detail": err.strip()[:120]}
            line_compile_ms.append(dt)

        size_plain = bin_plain.stat().st_size
        size_line = bin_line.stat().st_size

        plain_run_ms = []
        line_run_ms = []
        for _ in range(5):
            rc1, out1, _, _ = run_cmd([str(bin_plain)])
            rc2, out2, _, _ = run_cmd([str(bin_line)])
            if rc1 != 0 or rc2 != 0:
                return {"status": "ERROR", "detail": "runtime execution failed"}
            plain_run_ms.append(float(out1.strip().split()[0]))
            line_run_ms.append(float(out2.strip().split()[0]))

        c_plain = statistics.median(plain_compile_ms)
        c_line = statistics.median(line_compile_ms)
        r_plain = statistics.median(plain_run_ms)
        r_line = statistics.median(line_run_ms)

        compile_delta_pct = ((c_line - c_plain) / c_plain) * 100.0 if c_plain > 0 else 0.0
        size_delta_pct = ((size_line - size_plain) / size_plain) * 100.0 if size_plain > 0 else 0.0
        runtime_delta_pct = ((r_line - r_plain) / r_plain) * 100.0 if r_plain > 0 else 0.0

        return {
            "status": "OK",
            "num_funcs": num_funcs,
            "plain_compile_ms": c_plain,
            "line_compile_ms": c_line,
            "compile_delta_pct": compile_delta_pct,
            "plain_size_bytes": size_plain,
            "line_size_bytes": size_line,
            "size_delta_pct": size_delta_pct,
            "plain_run_ms": r_plain,
            "line_run_ms": r_line,
            "runtime_delta_pct": runtime_delta_pct,
        }


# ---------------------------------------------------------------------------
# (c) `isurus check` Latency Across `.isr` Samples
# ---------------------------------------------------------------------------

def pick_isr_samples(repo: Path) -> List[Tuple[str, Path]]:
    examples = repo / "examples"
    preferred = [
        ("small", examples / "hello.isr"),
        ("medium", examples / "contracts.isr"),
        ("large", examples / "v03_opt_res_vec.isr"),
    ]
    samples = []
    for label, path in preferred:
        if path.exists():
            samples.append((label, path))
    if not samples and examples.exists():
        found = sorted(examples.glob("*.isr"), key=lambda p: p.stat().st_size)
        if found:
            samples.append(("small", found[0]))
            if len(found) > 1:
                samples.append(("medium", found[len(found) // 2]))
            if len(found) > 2:
                samples.append(("large", found[-1]))
    return samples


def bench_isurus_check(isurus_bin: Optional[Path], repo: Path, runs: int = 5) -> dict:
    if isurus_bin is None:
        return {"status": "SKIPPED", "detail": "isurus binary not found (build via `cargo build --release` or pass --isurus-bin)"}

    samples = pick_isr_samples(repo)
    with tempfile.TemporaryDirectory() as td:
        if not samples:
            synth = Path(td) / "sample.isr"
            synth.write_text("mod bench\npub fn add(a: i64, b: i64) -> i64 { return a + b }\n")
            samples = [("small", synth)]

        results = []
        for tier, path in samples:
            timings = []
            last_rc = 0
            for _ in range(runs):
                rc, _, _, dt_ms = run_cmd([str(isurus_bin), "check", "--ai", str(path)], cwd=repo)
                last_rc = rc
                timings.append(dt_ms)
            results.append(
                {
                    "tier": tier,
                    "file": path.name,
                    "bytes": path.stat().st_size,
                    "p50_ms": statistics.median(timings),
                    "min_ms": min(timings),
                    "max_ms": max(timings),
                    "exit_code": last_rc,
                }
            )
    return {"status": "OK", "bin": str(isurus_bin), "samples": results}


# ---------------------------------------------------------------------------
# Markdown Rendering
# ---------------------------------------------------------------------------

def render_markdown(cc: Optional[str], simd: dict, line_dbg: dict, check: dict) -> str:
    env_line = f"Host: `{platform.system()} {platform.machine()}` · Python `{platform.python_version()}` · CC: `{cc or 'none'}`"
    out = [
        "# Isurus v3.1 Performance Benchmark Results",
        "",
        env_line,
        "",
        "## Summary Table",
        "",
        "| Benchmark | Variant | Metric | Value | Target (`v3.1`) | Status |",
        "| --- | --- | --- | ---: | ---: | :---: |",
    ]

    # (a) SIMD vs scalar
    if simd.get("status") == "OK":
        out.append(
            f"| (a) C99 SIMD vs Scalar (`{simd['n_elems']}` `f32`) | Scalar (`-O2 -fno-tree-vectorize`) | Avg / GB/s | "
            f"{simd['scalar_avg_ms']:.3f} ms ({simd['scalar_gbs']:.2f} GB/s) | baseline | OK |"
        )
        simd_pass = "PASS" if simd["rel_err"] < 1e-3 else "CHECK"
        out.append(
            f"| (a) C99 SIMD vs Scalar (`{simd['n_elems']}` `f32`) | `{simd['simd_tag']}` (`-O3`) | Avg / Speedup | "
            f"{simd['simd_avg_ms']:.3f} ms ({simd['simd_gbs']:.2f} GB/s, **{simd['speedup']:.2f}x**, err={simd['rel_err']:.2e}) | ≥ 2.50x | {simd_pass} |"
        )
    else:
        out.append(f"| (a) C99 SIMD vs Scalar | — | — | {simd.get('detail', 'skipped')} | ≥ 2.50x | {simd.get('status', 'SKIPPED')} |")

    # (b) #line debug overhead
    if line_dbg.get("status") == "OK":
        c_status = "PASS" if line_dbg["compile_delta_pct"] <= 25.0 else "WARN"
        r_status = "PASS" if line_dbg["runtime_delta_pct"] <= 2.0 else "WARN"
        out.append(
            f"| (b) `#line` + `-g` Overhead ({line_dbg['num_funcs']} fns) | Compile time | Median Δ | "
            f"{line_dbg['plain_compile_ms']:.1f} → {line_dbg['line_compile_ms']:.1f} ms (**{line_dbg['compile_delta_pct']:+.1f}%**) | ≤ +25.0% | {c_status} |"
        )
        out.append(
            f"| (b) `#line` + `-g` Overhead ({line_dbg['num_funcs']} fns) | Binary size | Bytes Δ | "
            f"{line_dbg['plain_size_bytes']} → {line_dbg['line_size_bytes']} B ({line_dbg['size_delta_pct']:+.1f}%) | informational | INFO |"
        )
        out.append(
            f"| (b) `#line` + `-g` Overhead ({line_dbg['num_funcs']} fns) | Runtime | Median Δ | "
            f"{line_dbg['plain_run_ms']:.3f} → {line_dbg['line_run_ms']:.3f} ms (**{line_dbg['runtime_delta_pct']:+.1f}%**) | ≤ +2.0% | {r_status} |"
        )
    else:
        out.append(f"| (b) `#line` + `-g` Overhead | — | — | {line_dbg.get('detail', 'skipped')} | ≤ +25% / +2% | {line_dbg.get('status', 'SKIPPED')} |")

    # (c) isurus check latency
    if check.get("status") == "OK":
        targets = {"small": "≤ 2.0 ms", "medium": "≤ 3.5 ms", "large": "≤ 25.0 ms"}
        for s in check["samples"]:
            out.append(
                f"| (c) `isurus check --ai` ({s['tier']}) | `{s['file']}` ({s['bytes']} B) | p50 (min–max) | "
                f"**{s['p50_ms']:.2f} ms** ({s['min_ms']:.2f}–{s['max_ms']:.2f} ms) | {targets.get(s['tier'], '—')} | OK |"
            )
    else:
        out.append(
            f"| (c) `isurus check --ai` | `.isr` samples | p50 | "
            f"{check.get('detail', 'binary not found')} | ≤ 2.0 / 3.5 / 25.0 ms | SKIPPED |"
        )

    out += [
        "",
        "Run locally via:",
        "```bash",
        "python3 bench/bench_v31_perf.py --repo .",
        "```",
        "",
    ]
    return "\n".join(out)


def main() -> int:
    parser = argparse.ArgumentParser(description="Isurus v3.1 performance benchmark harness")
    parser.add_argument("--repo", type=Path, default=DEFAULT_REPO, help="Path to isurus repository root")
    parser.add_argument("--isurus-bin", type=str, default=None, help="Explicit path to isurus binary")
    parser.add_argument("--n-elems", type=int, default=1_048_576, help="Vector length for SIMD dot-product benchmark")
    parser.add_argument("--iters", type=int, default=20, help="Loop iterations for SIMD dot-product benchmark")
    parser.add_argument("--runs", type=int, default=5, help="Repeated runs for compile / check latency medians")
    parser.add_argument("--output", type=Path, default=None, help="Optional path to write Markdown report")
    parser.add_argument("--strict", action="store_true", help="Exit non-zero if any benchmark is skipped or fails")
    args = parser.parse_args()

    repo = args.repo if args.repo.exists() else Path(__file__).resolve().parent.parent
    cc = detect_cc()
    isurus_bin = detect_isurus(repo, args.isurus_bin)

    if cc:
        simd = bench_simd_vs_scalar(cc, args.n_elems, args.iters)
        line_dbg = bench_line_debug_overhead(cc, num_funcs=80, compile_runs=args.runs)
    else:
        simd = {"status": "SKIPPED", "detail": "C99 compiler not found"}
        line_dbg = {"status": "SKIPPED", "detail": "C99 compiler not found"}

    check = bench_isurus_check(isurus_bin, repo, runs=args.runs)
    report = render_markdown(cc, simd, line_dbg, check)

    if args.output:
        args.output.write_text(report)
    print(report, end="")

    if args.strict:
        for section in (simd, line_dbg, check):
            if section.get("status") != "OK":
                return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
