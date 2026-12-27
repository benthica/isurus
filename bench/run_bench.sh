#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ISURUS_BIN="${ISURUS_BIN:-$ROOT_DIR/target/release/isurus}"
RUNS="${RUNS:-5}"
OUT_MD=""
OUT_JSON=""
TITLE="Isurus Performance Benchmark Baseline"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out)
            OUT_MD="$2"
            shift 2
            ;;
        --json)
            OUT_JSON="$2"
            shift 2
            ;;
        --runs)
            RUNS="$2"
            shift 2
            ;;
        --title)
            TITLE="$2"
            shift 2
            ;;
        --isurus)
            ISURUS_BIN="$2"
            shift 2
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 1
            ;;
    esac
done

if [[ ! -x "$ISURUS_BIN" ]]; then
    echo "error: isurus binary not found or not executable at $ISURUS_BIN" >&2
    exit 1
fi

python3 - "$ROOT_DIR" "$ISURUS_BIN" "$RUNS" "$OUT_MD" "$OUT_JSON" "$TITLE" << 'PYEOF'
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

root_dir, isurus_bin, runs_s, out_md, out_json, title = sys.argv[1:7]
runs = int(runs_s)
suite_dir = os.path.join(root_dir, "bench", "suite")
isurus_dir = os.path.join(suite_dir, "isurus")
rust_dir = os.path.join(suite_dir, "rust")
c99_dir = os.path.join(suite_dir, "c99")


def run_timed(cmd, cwd=None, env=None):
    t0 = time.perf_counter()
    p = subprocess.Popen(
        cmd,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    _, status, rusage = os.wait4(p.pid, 0)
    t1 = time.perf_counter()
    out = p.stdout.read().decode("utf-8", errors="replace")
    err = p.stderr.read().decode("utf-8", errors="replace")
    p.stdout.close()
    p.stderr.close()
    rc = os.waitstatus_to_exitcode(status)
    if rc != 0:
        raise RuntimeError(
            f"Command failed (rc={rc}): {' '.join(cmd)}\nstdout:\n{out}\nstderr:\n{err}"
        )
    wall = max(t1 - t0, 1e-9)
    cpu_time = rusage.ru_utime + rusage.ru_stime
    cpu_pct = (cpu_time / wall) * 100.0
    # On Linux ru_maxrss is in KiB; on macOS it is in bytes
    if sys.platform == "darwin":
        peak_mib = rusage.ru_maxrss / (1024.0 * 1024.0)
    else:
        peak_mib = rusage.ru_maxrss / 1024.0
    return {
        "wall_s": wall,
        "wall_ms": wall * 1000.0,
        "cpu_pct": cpu_pct,
        "peak_mib": peak_mib,
        "stdout": out,
        "stderr": err,
    }


def parse_kv(stdout):
    kv = {}
    for line in stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip()
    return kv


def copy_suite(work_dir):
    dst = os.path.join(work_dir, "suite")
    shutil.copytree(suite_dir, dst)
    return (
        os.path.join(dst, "isurus"),
        os.path.join(dst, "rust"),
        os.path.join(dst, "c99"),
    )


def build_c99_modular(src_dir, obj_dir, out_bin, opt_flag, only_mod=None):
    os.makedirs(obj_dir, exist_ok=True)
    mods = ["physics", "render", "campaign", "main"]
    t0 = time.perf_counter()
    for m in mods:
        if only_mod is not None and m != only_mod:
            continue
        c_file = os.path.join(src_dir, f"{m}.c")
        o_file = os.path.join(obj_dir, f"{m}.o")
        run_timed(["cc", "-std=c99", "-Wall", "-Wextra", opt_flag, "-c", c_file, "-o", o_file])
    objs = [os.path.join(obj_dir, f"{m}.o") for m in mods]
    run_timed(["cc", "-std=c99", opt_flag] + objs + ["-o", out_bin])
    return (time.perf_counter() - t0) * 1000.0


def apply_body_edit(path, lang, marker):
    with open(path, "r", encoding="utf-8") as f:
        text = f.read()
    if lang == "isurus":
        target = "let mut total_hash = 987654321"
        repl = f"let mut total_hash = 987654321\n    let _inc = {marker}"
    elif lang == "rust":
        target = "let mut total_hash: i64 = 987_654_321;"
        repl = f"let mut total_hash: i64 = 987_654_321;\n    let _inc: i64 = {marker};"
    elif lang == "c99":
        target = "int64_t total_hash = 987654321LL;"
        repl = f"int64_t total_hash = 987654321LL;\n    int64_t _inc = {marker}LL; (void)_inc;"
    else:
        raise ValueError(lang)
    assert target in text, f"Marker target not found in {path}"
    with open(path, "w", encoding="utf-8") as f:
        f.write(text.replace(target, repl, 1))
    return text


def measure_compile_isurus(work_dir, release):
    fresh_ms = []
    inc_ms = []
    flags = ["--release"] if release else []
    for i in range(runs):
        run_dir = os.path.join(work_dir, f"isr_{'rel' if release else 'dev'}_{i}")
        shutil.copytree(isurus_dir, run_dir, ignore=shutil.ignore_patterns(".isurus-cache", ".isr", "target"))
        main_isr = os.path.join(run_dir, "src", "main.isr")
        out_bin = os.path.join(run_dir, "bench_bin")
        # Fresh build (no prior .isurus-cache)
        r_fresh = run_timed([isurus_bin, "build"] + flags + [main_isr, "-o", out_bin], cwd=run_dir)
        fresh_ms.append(r_fresh["wall_ms"])
        # Incremental 1-line body edit in campaign.isr
        camp = os.path.join(run_dir, "src", "campaign.isr")
        apply_body_edit(camp, "isurus", i + 1)
        r_inc = run_timed([isurus_bin, "build"] + flags + [main_isr, "-o", out_bin], cwd=run_dir)
        inc_ms.append(r_inc["wall_ms"])
        shutil.rmtree(run_dir)
    return statistics.median(fresh_ms), statistics.median(inc_ms)


def measure_compile_rust(work_dir, release):
    fresh_ms = []
    inc_ms = []
    flags = ["--release"] if release else []
    for i in range(runs):
        run_dir = os.path.join(work_dir, f"rs_{'rel' if release else 'dev'}_{i}")
        shutil.copytree(rust_dir, run_dir, ignore=shutil.ignore_patterns(".isurus-cache", ".isr", "target"))
        target_dir = os.path.join(run_dir, "target")
        manifest = os.path.join(run_dir, "Cargo.toml")
        r_fresh = run_timed(
            ["cargo", "build", "--quiet", "--manifest-path", manifest, "--target-dir", target_dir] + flags,
            cwd=run_dir,
        )
        fresh_ms.append(r_fresh["wall_ms"])
        camp = os.path.join(run_dir, "src", "campaign.rs")
        apply_body_edit(camp, "rust", i + 1)
        r_inc = run_timed(
            ["cargo", "build", "--quiet", "--manifest-path", manifest, "--target-dir", target_dir] + flags,
            cwd=run_dir,
        )
        inc_ms.append(r_inc["wall_ms"])
        shutil.rmtree(run_dir)
    return statistics.median(fresh_ms), statistics.median(inc_ms)


def measure_compile_c99(work_dir, release):
    fresh_ms = []
    inc_ms = []
    opt_flag = "-O3" if release else "-O0"
    for i in range(runs):
        run_dir = os.path.join(work_dir, f"c99_{'rel' if release else 'dev'}_{i}")
        shutil.copytree(c99_dir, run_dir)
        obj_dir = os.path.join(run_dir, "obj")
        out_bin = os.path.join(run_dir, "bench_bin")
        t_fresh = build_c99_modular(run_dir, obj_dir, out_bin, opt_flag, only_mod=None)
        fresh_ms.append(t_fresh)
        camp = os.path.join(run_dir, "campaign.c")
        apply_body_edit(camp, "c99", i + 1)
        t_inc = build_c99_modular(run_dir, obj_dir, out_bin, opt_flag, only_mod="campaign")
        inc_ms.append(t_inc)
        shutil.rmtree(run_dir)
    return statistics.median(fresh_ms), statistics.median(inc_ms)


with tempfile.TemporaryDirectory(prefix="isurus_bench_") as work_dir:
    isr_w, rs_w, c99_w = copy_suite(work_dir)
    bin_dir = os.path.join(work_dir, "bins")
    os.makedirs(bin_dir, exist_ok=True)

    # 1. Build release binaries for runtime benchmark
    isr_bin = os.path.join(bin_dir, "isurus_rel")
    run_timed([isurus_bin, "build", "--release", os.path.join(isr_w, "src", "main.isr"), "-o", isr_bin], cwd=isr_w)

    rs_target = os.path.join(work_dir, "rs_rt_target")
    run_timed(
        ["cargo", "build", "--quiet", "--release", "--manifest-path", os.path.join(rs_w, "Cargo.toml"), "--target-dir", rs_target],
        cwd=rs_w,
    )
    rs_bin = os.path.join(rs_target, "release", "rust_perf_suite")

    c99_bin = os.path.join(bin_dir, "c99_rel")
    build_c99_modular(c99_w, os.path.join(work_dir, "c99_rt_obj"), c99_bin, "-O3")

    # 2. Verify exact checksum parity before recording timings
    bins = {"isurus": isr_bin, "rust": rs_bin, "c99": c99_bin}
    checksums = {}
    meta_steps = None
    meta_frames = None
    for lang, bpath in bins.items():
        res = run_timed([bpath])
        kv = parse_kv(res["stdout"])
        checksums[lang] = kv.get("checksum", "")
        meta_steps = int(kv["steps"])
        meta_frames = int(kv["frames"])

    if len(set(checksums.values())) != 1 or not checksums["isurus"]:
        raise RuntimeError(f"Checksum mismatch across languages: {checksums}")
    verified_checksum = checksums["isurus"]

    # 3. Measure runtime (median of RUNS)
    runtime_results = {}
    for lang, bpath in bins.items():
        # Warmup 1 run
        run_timed([bpath])
        walls = []
        cpus = []
        rams = []
        for _ in range(runs):
            r = run_timed([bpath])
            kv = parse_kv(r["stdout"])
            assert kv.get("checksum") == verified_checksum
            walls.append(r["wall_s"])
            cpus.append(r["cpu_pct"])
            rams.append(r["peak_mib"])
        med_wall_s = statistics.median(walls)
        runtime_results[lang] = {
            "fps": meta_frames / med_wall_s,
            "steps_per_sec": meta_steps / med_wall_s,
            "five_campaigns_ms": med_wall_s * 1000.0,
            "avg_cpu_pct": statistics.median(cpus),
            "peak_ram_mib": statistics.median(rams),
        }

    # 4. Measure compilation (median of RUNS)
    compile_results = {}
    isr_dev_f, isr_dev_i = measure_compile_isurus(work_dir, release=False)
    isr_rel_f, isr_rel_i = measure_compile_isurus(work_dir, release=True)
    compile_results["isurus"] = {
        "fresh_dev_ms": isr_dev_f,
        "inc_dev_ms": isr_dev_i,
        "fresh_rel_ms": isr_rel_f,
        "inc_rel_ms": isr_rel_i,
    }

    rs_dev_f, rs_dev_i = measure_compile_rust(work_dir, release=False)
    rs_rel_f, rs_rel_i = measure_compile_rust(work_dir, release=True)
    compile_results["rust"] = {
        "fresh_dev_ms": rs_dev_f,
        "inc_dev_ms": rs_dev_i,
        "fresh_rel_ms": rs_rel_f,
        "inc_rel_ms": rs_rel_i,
    }

    c_dev_f, c_dev_i = measure_compile_c99(work_dir, release=False)
    c_rel_f, c_rel_i = measure_compile_c99(work_dir, release=True)
    compile_results["c99"] = {
        "fresh_dev_ms": c_dev_f,
        "inc_dev_ms": c_dev_i,
        "fresh_rel_ms": c_rel_f,
        "inc_rel_ms": c_rel_i,
    }

cc_ver = subprocess.check_output(["cc", "--version"], text=True).splitlines()[0]
rustc_ver = subprocess.check_output(["rustc", "--version"], text=True).strip()
isurus_ver = subprocess.check_output([isurus_bin, "--version"], text=True).strip()

payload = {
    "title": title,
    "runs": runs,
    "checksum": verified_checksum,
    "steps": meta_steps,
    "frames": meta_frames,
    "environment": {
        "os": platform.platform(),
        "arch": platform.machine(),
        "cpus": os.cpu_count(),
        "cc": cc_ver,
        "rustc": rustc_ver,
        "isurus": isurus_ver,
    },
    "runtime": runtime_results,
    "compile": compile_results,
}

md = []
md.append(f"# {title}\n")
md.append(f"- **Workload**: Deterministic 2D entity/physics simulation (`192` entities, `5` campaigns x `240` steps = `{meta_steps}` steps) + offscreen software framebuffer (`160x120`, `{meta_frames}` frames)")
md.append(f"- **Verified Checksum (Isurus == Rust == C99)**: `{verified_checksum}`")
md.append(f"- **Runs**: Median of `{runs}` runs per metric (1 warmup run for runtime)")
md.append(f"- **Host**: `{payload['environment']['os']}` (`{payload['environment']['arch']}`, `{payload['environment']['cpus']}` CPUs)")
md.append(f"- **Toolchains**: `{isurus_ver}` | `{rustc_ver}` | `{cc_ver}`\n")

md.append("## Runtime Performance (Release)\n")
md.append("| Metric | Isurus | Rust | C99 |")
md.append("| --- | ---: | ---: | ---: |")
md.append(
    f"| Uncapped offscreen FPS | {runtime_results['isurus']['fps']:.1f} | {runtime_results['rust']['fps']:.1f} | {runtime_results['c99']['fps']:.1f} |"
)
md.append(
    f"| Simulation steps/sec | {runtime_results['isurus']['steps_per_sec']:.1f} | {runtime_results['rust']['steps_per_sec']:.1f} | {runtime_results['c99']['steps_per_sec']:.1f} |"
)
md.append(
    f"| Five campaigns (ms) | {runtime_results['isurus']['five_campaigns_ms']:.2f} | {runtime_results['rust']['five_campaigns_ms']:.2f} | {runtime_results['c99']['five_campaigns_ms']:.2f} |"
)
md.append(
    f"| Average CPU (%) | {runtime_results['isurus']['avg_cpu_pct']:.1f}% | {runtime_results['rust']['avg_cpu_pct']:.1f}% | {runtime_results['c99']['avg_cpu_pct']:.1f}% |"
)
md.append(
    f"| Peak RAM (MiB) | {runtime_results['isurus']['peak_ram_mib']:.2f} | {runtime_results['rust']['peak_ram_mib']:.2f} | {runtime_results['c99']['peak_ram_mib']:.2f} |\n"
)

md.append("## Compilation Latency (ms, Median of 5 Runs)\n")
md.append("| Build Scenario | Isurus (ms) | Rust (ms) | C99 (ms) |")
md.append("| --- | ---: | ---: | ---: |")
md.append(
    f"| Fresh dev | {compile_results['isurus']['fresh_dev_ms']:.1f} | {compile_results['rust']['fresh_dev_ms']:.1f} | {compile_results['c99']['fresh_dev_ms']:.1f} |"
)
md.append(
    f"| Incremental dev (1-line body edit) | {compile_results['isurus']['inc_dev_ms']:.1f} | {compile_results['rust']['inc_dev_ms']:.1f} | {compile_results['c99']['inc_dev_ms']:.1f} |"
)
md.append(
    f"| Fresh release | {compile_results['isurus']['fresh_rel_ms']:.1f} | {compile_results['rust']['fresh_rel_ms']:.1f} | {compile_results['c99']['fresh_rel_ms']:.1f} |"
)
md.append(
    f"| Incremental release (1-line body edit) | {compile_results['isurus']['inc_rel_ms']:.1f} | {compile_results['rust']['inc_rel_ms']:.1f} | {compile_results['c99']['inc_rel_ms']:.1f} |"
)

report = "\n".join(md) + "\n"
print(report)

if out_md:
    with open(out_md, "w", encoding="utf-8") as f:
        f.write(report)
if out_json:
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
PYEOF
