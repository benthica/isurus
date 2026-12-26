#!/usr/bin/env python3
"""Wave 15 iterator pipeline benchmark runner & Markdown report generator.

Compares:
  1. C99 eager multi-pass (intermediate heap allocations per stage)
  2. C99 fused single-pass (zero intermediate allocations, matching Isurus `.iter()`)
  3. Python 3 list-comprehension (eager) vs generator expression (lazy)
  4. Node.js `.slice().filter().map().slice().reduce()` (eager) vs fused loop

All numbers are measured live on the host machine and written to
`bench/WAVE15_ITER_BENCHMARK.md`.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
BENCH_DIR = ROOT / "bench"
C_SRC = BENCH_DIR / "wave15_iter_bench.c"
REPORT_MD = BENCH_DIR / "WAVE15_ITER_BENCHMARK.md"

CASES = [
    (100_000, 50, 7, 10),
    (1_000_000, 20, 3, 5),
]


def run_cmd(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, check=True, text=True, capture_output=True, **kwargs)


def get_system_info() -> dict[str, str]:
    cpu = "unknown"
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.lower().startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    except OSError:
        cpu = platform.processor() or "unknown"

    mem = "unknown"
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                kb = int(line.split()[1])
                mem = f"{kb / (1024 * 1024):.1f} GiB"
                break
    except OSError:
        pass

    cc = shutil.which("cc") or shutil.which("gcc") or "cc"
    cc_ver = run_cmd([cc, "--version"]).stdout.splitlines()[0]
    py_ver = f"Python {platform.python_version()}"
    node_bin = shutil.which("node")
    node_ver = run_cmd([node_bin, "--version"]).stdout.strip() if node_bin else "not installed"

    try:
        git_commit = run_cmd(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT).stdout.strip()
    except Exception:
        git_commit = "unknown"

    return {
        "cpu": cpu,
        "vcpus": str(os.cpu_count() or 1),
        "mem": mem,
        "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "cc": cc,
        "cc_ver": cc_ver,
        "py_ver": py_ver,
        "node_bin": node_bin or "",
        "node_ver": node_ver,
        "git_commit": git_commit,
    }


def bench_c99(cc: str) -> list[dict[str, Any]]:
    with tempfile.TemporaryDirectory(prefix="w15_iter_c99_") as td:
        exe = Path(td) / "wave15_iter_bench"
        run_cmd([cc, "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror", str(C_SRC), "-o", str(exe)])
        proc = run_cmd([str(exe)])
        rows = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        return rows


def bench_python() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for n, _c_iters, _py_warmup, py_iters in CASES:
        skip_n = n // 10
        take_n = n // 2
        data = [i * 5 + 2 for i in range(n)]

        def eager_listcomp(xs: list[int]) -> int:
            s1 = xs[skip_n:]
            s2 = [v for v in s1 if v % 3 != 0]
            s3 = [v * 7 + 13 for v in s2]
            s4 = s3[:take_n]
            return sum(s4)

        def lazy_gen(xs: list[int]) -> int:
            total = 0
            taken = 0
            for i in range(skip_n, len(xs)):
                v = xs[i]
                if v % 3 != 0:
                    total += v * 7 + 13
                    taken += 1
                    if taken >= take_n:
                        break
            return total

        def lazy_genexpr(xs: list[int]) -> int:
            gen = (v * 7 + 13 for v in xs[skip_n:] if v % 3 != 0)
            total = 0
            for idx, v in enumerate(gen):
                if idx >= take_n:
                    break
                total += v
            return total

        chk_e = eager_listcomp(data)
        chk_g = lazy_genexpr(data)
        chk_l = lazy_gen(data)
        assert chk_e == chk_g == chk_l, f"Python checksum mismatch: {chk_e} {chk_g} {chk_l}"

        for variant, fn in [
            ("list-comp (eager)", eager_listcomp),
            ("gen-expr (lazy)", lazy_genexpr),
        ]:
            fn(data)  # warmup
            times: list[float] = []
            for _ in range(py_iters):
                t0 = time.perf_counter()
                chk = fn(data)
                t1 = time.perf_counter()
                assert chk == chk_e
                times.append((t1 - t0) * 1000.0)
            med = statistics.median(times)
            rows.append({
                "lang": "python3",
                "variant": variant,
                "n": n,
                "iters": py_iters,
                "median_ms": med,
                "min_ms": min(times),
                "max_ms": max(times),
                "throughput_meps": (n / 1e6) / (med / 1000.0),
                "malloc_calls": -1,
                "bytes_allocated": -1,
                "checksum": chk_e,
            })
    return rows


def bench_node(node_bin: str) -> list[dict[str, Any]]:
    if not node_bin:
        return []
    script = r"""
const { performance } = require('perf_hooks');

function median(arr) {
  const s = arr.slice().sort((a, b) => a - b);
  const m = Math.floor(s.length / 2);
  return s.length % 2 === 1 ? s[m] : 0.5 * (s[m - 1] + s[m]);
}

const cases = [
  [100000, 3, 15],
  [1000000, 2, 7],
];

for (const [n, warmup, iters] of cases) {
  const skipN = Math.floor(n / 10);
  const takeN = Math.floor(n / 2);
  const data = new Array(n);
  for (let i = 0; i < n; i++) data[i] = i * 5 + 2;

  const eagerFn = (xs) =>
    xs.slice(skipN)
      .filter((v) => v % 3 !== 0)
      .map((v) => v * 7 + 13)
      .slice(0, takeN)
      .reduce((acc, v) => acc + v, 0);

  const fusedFn = (xs) => {
    let acc = 0;
    let taken = 0;
    for (let i = skipN; i < xs.length; i++) {
      const v = xs[i];
      if (v % 3 !== 0) {
        acc += v * 7 + 13;
        taken += 1;
        if (taken >= takeN) break;
      }
    }
    return acc;
  };

  const chkE = eagerFn(data);
  const chkF = fusedFn(data);
  if (chkE !== chkF) {
    throw new Error(`Node checksum mismatch for N=${n}: ${chkE} !== ${chkF}`);
  }

  for (const [variant, fn] of [
    ['chain .filter().map().reduce()', eagerFn],
    ['fused loop', fusedFn],
  ]) {
    for (let w = 0; w < warmup; w++) fn(data);
    const times = [];
    for (let it = 0; it < iters; it++) {
      const t0 = performance.now();
      const r = fn(data);
      const t1 = performance.now();
      if (r !== chkE) throw new Error('checksum drift');
      times.push(t1 - t0);
    }
    const med = median(times);
    console.log(JSON.stringify({
      lang: 'node',
      variant,
      n,
      iters,
      median_ms: med,
      min_ms: Math.min(...times),
      max_ms: Math.max(...times),
      throughput_meps: (n / 1e6) / (med / 1000.0),
      malloc_calls: -1,
      bytes_allocated: -1,
      checksum: chkE,
    }));
  }
}
"""
    proc = run_cmd([node_bin, "-e", script])
    return [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]


def format_bytes(b: int) -> str:
    if b < 0:
        return "n/a (GC)"
    if b == 0:
        return "0 B"
    if b >= 1024 * 1024:
        return f"{b:,} B ({b / (1024 * 1024):.2f} MiB)"
    return f"{b:,} B ({b / 1024:.1f} KiB)"


def render_report(info: dict[str, str], rows: list[dict[str, Any]]) -> str:
    now_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [
        "# Wave 15 Benchmark Report — Eager Multi-Pass vs Fused Zero-Allocation Iterator Pipeline",
        "",
        f"- **Generated (UTC)**: `{now_utc}`",
        f"- **Git Commit**: `{info['git_commit']}`",
        f"- **CPU**: `{info['cpu']}` ({info['vcpus']} vCPUs)",
        f"- **Memory**: `{info['mem']}`",
        f"- **OS / Kernel**: `{info['os']}`",
        f"- **C Compiler**: `{info['cc_ver']}` (`-std=c99 -O2 -Wall -Wextra -Werror`, zero `-lm`)",
        f"- **Python**: `{info['py_ver']}`",
        f"- **Node.js**: `{info['node_ver']}`",
        "",
        "> All numbers below are real measured results collected on this VM by running `python3 bench/wave15_iter_bench.py`.",
        "",
        "## Pipeline Definition",
        "",
        "4-stage pipeline over deterministic `int64_t` input `data[i] = i * 5 + 2`:",
        "",
        "1. `skip(N / 10)`",
        "2. `filter(x % 3 != 0)`",
        "3. `map(x * 7 + 13)`",
        "4. `take(N / 2) -> sum()`",
        "",
        "Every implementation is verified to produce the exact same checksum for each `N`.",
        "",
    ]

    for n, _, _, _ in CASES:
        subset = [r for r in rows if r["n"] == n]
        chk = subset[0]["checksum"]
        for r in subset:
            assert r["checksum"] == chk, f"Cross-language checksum mismatch for N={n}"
        fused = next(r for r in subset if r["lang"] == "c99" and r["variant"] == "fused")
        eager = next(r for r in subset if r["lang"] == "c99" and r["variant"] == "eager")

        lines += [
            f"## Results — `N = {n:,}` (checksum = `{chk}`)",
            "",
            "| Runtime | Variant | Iters | Median (ms) | Min (ms) | Max (ms) | Throughput (M elems/s) | Malloc Calls | Bytes Allocated | vs C99 Fused |",
            "|---------|---------|------:|------------:|---------:|---------:|-----------------------:|-------------:|----------------:|-------------:|",
        ]
        for r in subset:
            malloc_str = f"{r['malloc_calls']}" if r["malloc_calls"] >= 0 else "n/a (GC)"
            ratio = r["median_ms"] / fused["median_ms"] if fused["median_ms"] > 0 else 0.0
            lines.append(
                f"| `{r['lang']}` | {r['variant']} | {r['iters']} | "
                f"{r['median_ms']:.4f} | {r['min_ms']:.4f} | {r['max_ms']:.4f} | "
                f"{r['throughput_meps']:.2f} | {malloc_str} | {format_bytes(r['bytes_allocated'])} | {ratio:.2f}x |"
            )

        speedup = eager["median_ms"] / fused["median_ms"] if fused["median_ms"] > 0 else 0.0
        lines += [
            "",
            f"- **C99 Fused vs Eager speedup (`N = {n:,}`)**: **{speedup:.2f}x** faster, eliminating **{eager['malloc_calls']}** heap allocations (**{format_bytes(eager['bytes_allocated'])}** intermediate traffic → **0 B**).",
            "",
        ]

    lines += [
        "## Reproducing",
        "",
        "```bash",
        "cc -std=c99 -O2 -Wall -Wextra -Werror bench/wave15_iter_bench.c -o /tmp/wave15_iter_bench",
        "/tmp/wave15_iter_bench",
        "python3 bench/wave15_iter_bench.py",
        "```",
        "",
    ]
    return "\n".join(lines)


def main() -> None:
    info = get_system_info()
    c_rows = bench_c99(info["cc"])
    py_rows = bench_python()
    node_rows = bench_node(info["node_bin"])
    all_rows = c_rows + py_rows + node_rows
    md = render_report(info, all_rows)
    REPORT_MD.write_text(md)
    print(md)


if __name__ == "__main__":
    main()
