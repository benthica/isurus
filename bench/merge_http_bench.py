#!/usr/bin/env python3
"""Multi-run HTTP benchmark statistical aggregator & honesty validator.

Pure Python 3 standard library.

Supported input JSON shapes per file:
1. A list of cell records: ``[{...}, ...]``
2. An artifact object: ``{"meta": {...}, "results": [{...}, ...]}``
   (also accepts ``"cells"`` in place of ``"results"``).

Normalized cell schema (supports both simplified keys and HTTP_BENCH.md keys):
- ``target`` (str, required)
- ``mode`` or ``connection_mode`` (str, required; e.g. "keep-alive", "close")
- ``concurrency`` or ``c`` (int, required)
- ``rps`` or ``req_per_s`` (float | null)
- ``p50_ms`` (float | null)
- ``p95_ms`` (float | null)
- ``p99_ms`` (float | null)
- ``max_ms`` (float | null, optional)
- ``rss_kib`` or ``rss_peak_kib`` (float | null)
- ``errors`` or (``error_requests`` + ``non_2xx_requests``) (int, default 0)
- ``reason`` (str, optional; used when a cell is N/A / failed)

Honesty policy (aligned with HTTP_BENCH.md §4):
- Never fabricates missing numbers; unrun/failed cells render as ``N/A``.
- Never blends connection modes or concurrency levels.
- Flags error-tainted cells (``errors > 0``) and suppresses comparative
  ratios vs baseline whenever either the target or baseline cell is error-tainted.
- Warns if input artifacts declare conflicting ``meta`` fields such as
  ``platform``, ``cpu_model``, ``mode`` (fixed vs duration), or ``requests``.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import math
import statistics
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

CORE_METRICS = ("rps", "p50_ms", "p95_ms", "p99_ms", "rss_kib")
OPTIONAL_METRICS = ("max_ms",)
ALL_METRICS = CORE_METRICS + OPTIONAL_METRICS
INVALID_STATUSES = {
    "na",
    "n/a",
    "not_run",
    "missing_toolchain",
    "compile_error",
    "runtime_error",
    "timeout",
    "error",
    "failed",
}


def _to_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        num = float(value)
        return num if math.isfinite(num) else None
    return None


def _to_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and math.isfinite(value) and value.is_integer():
        return int(value)
    return None


def percentile_linear(sorted_values: list[float], pct: float) -> float:
    """Compute percentile (0..100) using linear interpolation (type 7 / R / NumPy default)."""
    if not sorted_values:
        raise ValueError("percentile_linear requires a non-empty list")
    n = len(sorted_values)
    if n == 1:
        return sorted_values[0]
    rank = (pct / 100.0) * (n - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return sorted_values[lo]
    weight = rank - lo
    return sorted_values[lo] * (1.0 - weight) + sorted_values[hi] * weight


def summarize_values(values: list[float]) -> dict[str, Any] | None:
    """Return count, median, min, max, q1, q3, iqr for a list of floats."""
    if not values:
        return None
    s = sorted(values)
    q1 = percentile_linear(s, 25.0)
    q3 = percentile_linear(s, 75.0)
    return {
        "n": len(s),
        "median": float(statistics.median(s)),
        "min": float(s[0]),
        "max": float(s[-1]),
        "q1": float(q1),
        "q3": float(q3),
        "iqr": float(q3 - q1),
    }


def normalize_cell(raw: dict[str, Any], source_file: str) -> dict[str, Any]:
    """Normalize a raw cell dictionary into the canonical internal schema."""
    if not isinstance(raw, dict):
        raise ValueError(f"{source_file}: cell entry must be an object, got {type(raw).__name__}")

    target = raw.get("target")
    if not isinstance(target, str) or not target.strip():
        raise ValueError(f"{source_file}: cell missing non-empty string 'target'")
    target = target.strip()

    mode = raw.get("mode", raw.get("connection_mode"))
    if not isinstance(mode, str) or not mode.strip():
        raise ValueError(f"{source_file}: cell for target={target!r} missing 'mode'/'connection_mode'")
    mode = mode.strip()

    conc_raw = raw.get("concurrency", raw.get("c"))
    concurrency = _to_int(conc_raw)
    if concurrency is None or concurrency <= 0:
        raise ValueError(
            f"{source_file}: cell for target={target!r} mode={mode!r} has invalid 'concurrency': {conc_raw!r}"
        )

    status_raw = raw.get("status")
    status = str(status_raw).strip().lower() if status_raw is not None else ""
    reason_raw = raw.get("reason")
    reason = str(reason_raw).strip() if reason_raw is not None and str(reason_raw).strip() else None

    if "errors" in raw and raw["errors"] is not None:
        errors_val = _to_int(raw["errors"])
        if errors_val is None or errors_val < 0:
            raise ValueError(
                f"{source_file}: cell for target={target!r} mode={mode!r} c={concurrency} has invalid 'errors': {raw['errors']!r}"
            )
        errors = errors_val
    else:
        err_req = _to_int(raw.get("error_requests")) or 0
        non_2xx = _to_int(raw.get("non_2xx_requests")) or 0
        errors = max(0, err_req) + max(0, non_2xx)

    metrics: dict[str, float | None] = {
        "rps": _to_float(raw.get("rps", raw.get("req_per_s"))),
        "p50_ms": _to_float(raw.get("p50_ms")),
        "p95_ms": _to_float(raw.get("p95_ms")),
        "p99_ms": _to_float(raw.get("p99_ms")),
        "rss_kib": _to_float(raw.get("rss_kib", raw.get("rss_peak_kib"))),
        "max_ms": _to_float(raw.get("max_ms")),
    }

    is_invalid = status in INVALID_STATUSES or metrics["rps"] is None
    if is_invalid and reason is None:
        reason = status if status in INVALID_STATUSES else "missing_data"

    return {
        "target": target,
        "mode": mode,
        "concurrency": concurrency,
        "errors": errors,
        "error_tainted": errors > 0,
        "is_valid": not is_invalid,
        "reason": reason,
        "source_file": source_file,
        "metrics": metrics,
    }


def load_input_files(paths: list[str | Path]) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """Load and normalize records from one or more JSON files."""
    all_cells: list[dict[str, Any]] = []
    meta_records: list[dict[str, Any]] = []
    warnings: list[str] = []

    for p in paths:
        path = Path(p)
        with path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)

        if isinstance(data, list):
            raw_cells = data
            meta = None
        elif isinstance(data, dict):
            if "meta" in data and isinstance(data["meta"], dict):
                meta = dict(data["meta"])
                meta["_source_file"] = str(path)
                meta_records.append(meta)
            if isinstance(data.get("results"), list):
                raw_cells = data["results"]
            elif isinstance(data.get("cells"), list):
                raw_cells = data["cells"]
            else:
                raise ValueError(f"{path}: object JSON must contain a 'results' or 'cells' list")
        else:
            raise ValueError(f"{path}: top-level JSON must be a list or object")

        for item in raw_cells:
            all_cells.append(normalize_cell(item, str(path)))

    # Check for conflicting meta across files (HTTP_BENCH.md §1.2 & §4.3)
    for key in ("platform", "cpu_model", "mode", "requests", "duration_s"):
        seen: dict[str, list[str]] = defaultdict(list)
        for m in meta_records:
            if key in m and m[key] is not None:
                seen[str(m[key])].append(str(m.get("_source_file", "")))
        if len(seen) > 1:
            detail = "; ".join(f"{val!r} ({', '.join(files)})" for val, files in sorted(seen.items()))
            warnings.append(f"conflicting meta.{key} across input files: {detail}")

    return all_cells, meta_records, warnings


def merge_results(
    paths: list[str | Path],
    baseline: str = "isurus",
) -> dict[str, Any]:
    """Aggregate repeated HTTP bench runs into statistics and honesty-checked ratios."""
    cells, meta_records, warnings = load_input_files(paths)

    grouped: dict[tuple[str, int, str], list[dict[str, Any]]] = defaultdict(list)
    for c in cells:
        grouped[(c["mode"], c["concurrency"], c["target"])].append(c)

    # First pass: compute per-cell stats
    agg_map: dict[tuple[str, int, str], dict[str, Any]] = {}
    for key in sorted(grouped.keys()):
        mode, concurrency, target = key
        items = grouped[key]
        valid_items = [x for x in items if x["is_valid"]]
        total_errors = sum(x["errors"] for x in items)
        runs_error_tainted = sum(1 for x in items if x["error_tainted"])
        reasons = sorted({x["reason"] for x in items if x["reason"] is not None})

        stats: dict[str, dict[str, Any] | None] = {}
        for metric in CORE_METRICS:
            vals = [x["metrics"][metric] for x in valid_items if x["metrics"][metric] is not None]
            stats[metric] = summarize_values(vals)

        for metric in OPTIONAL_METRICS:
            vals = [x["metrics"][metric] for x in valid_items if x["metrics"][metric] is not None]
            if vals:
                stats[metric] = summarize_values(vals)

        agg_map[key] = {
            "target": target,
            "mode": mode,
            "concurrency": concurrency,
            "runs_total": len(items),
            "runs_valid": len(valid_items),
            "runs_error_tainted": runs_error_tainted,
            "total_errors": total_errors,
            "error_tainted": total_errors > 0,
            "status": "na" if not valid_items else ("error_tainted" if total_errors > 0 else "ok"),
            "reasons": reasons,
            "stats": stats,
            "ratios_vs_baseline": {},
            "ratio_status": None,
        }

    # Second pass: compute honesty-checked ratios vs baseline within each (mode, concurrency)
    for key in sorted(agg_map.keys()):
        mode, concurrency, target = key
        entry = agg_map[key]
        base_entry = agg_map.get((mode, concurrency, baseline))

        if target == baseline:
            if not entry["is_valid"] if "is_valid" in entry else entry["runs_valid"] == 0:
                entry["ratio_status"] = "baseline_na"
            elif entry["error_tainted"]:
                entry["ratio_status"] = "baseline_error_tainted"
            else:
                entry["ratio_status"] = "baseline"
                for metric in CORE_METRICS:
                    if entry["stats"].get(metric) is not None and entry["stats"][metric]["median"] > 0:
                        entry["ratios_vs_baseline"][metric] = 1.0
                    else:
                        entry["ratios_vs_baseline"][metric] = None
            continue

        if base_entry is None:
            entry["ratio_status"] = "baseline_missing"
        elif base_entry["runs_valid"] == 0:
            entry["ratio_status"] = "baseline_na"
        elif base_entry["error_tainted"]:
            entry["ratio_status"] = "baseline_error_tainted"
        elif entry["runs_valid"] == 0:
            entry["ratio_status"] = "target_na"
        elif entry["error_tainted"]:
            entry["ratio_status"] = "target_error_tainted"
        else:
            entry["ratio_status"] = "ok"
            for metric in CORE_METRICS:
                t_stat = entry["stats"].get(metric)
                b_stat = base_entry["stats"].get(metric)
                if t_stat is not None and b_stat is not None and b_stat["median"] > 0:
                    entry["ratios_vs_baseline"][metric] = t_stat["median"] / b_stat["median"]
                else:
                    entry["ratios_vs_baseline"][metric] = None

        if entry["ratio_status"] != "ok":
            for metric in CORE_METRICS:
                entry["ratios_vs_baseline"][metric] = None

    error_tainted_cells = [
        {
            "target": e["target"],
            "mode": e["mode"],
            "concurrency": e["concurrency"],
            "total_errors": e["total_errors"],
            "runs_error_tainted": e["runs_error_tainted"],
            "runs_total": e["runs_total"],
        }
        for e in agg_map.values()
        if e["error_tainted"]
    ]

    return {
        "schema_version": "1.0",
        "generated_utc": dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
        "baseline_target": baseline,
        "input_files": [str(p) for p in paths],
        "meta_sources": meta_records,
        "warnings": warnings,
        "summary": {
            "total_input_cells": len(cells),
            "total_aggregated_cells": len(agg_map),
            "error_tainted_cell_count": len(error_tainted_cells),
        },
        "error_tainted_cells": error_tainted_cells,
        "cells": [agg_map[k] for k in sorted(agg_map.keys())],
    }


def _fmt_stat(stat: dict[str, Any] | None, precision: int = 2) -> str:
    if stat is None:
        return "N/A"
    fmt = f"{{:.{precision}f}}"
    med = fmt.format(stat["median"])
    lo = fmt.format(stat["min"])
    hi = fmt.format(stat["max"])
    iqr = fmt.format(stat["iqr"])
    return f"{med} [{lo}..{hi}, IQR {iqr}]"


def _fmt_ratio(val: float | None, status: str | None) -> str:
    if val is None:
        if status and status not in ("ok", "baseline"):
            return f"N/A ({status})"
        return "N/A"
    return f"{val:.2f}x"


def render_markdown(merged: dict[str, Any]) -> str:
    """Render aggregated benchmark dictionary as clean Markdown tables grouped by mode."""
    baseline = merged["baseline_target"]
    lines: list[str] = [
        "# Merged HTTP Load Benchmark Summary",
        "",
        f"- **Generated (UTC):** `{merged['generated_utc']}`",
        f"- **Baseline target:** `{baseline}`",
        f"- **Input files ({len(merged['input_files'])}):** "
        + ", ".join(f"`{p}`" for p in merged["input_files"]),
        f"- **Aggregated cells:** `{merged['summary']['total_aggregated_cells']}` "
        f"(error-tainted: `{merged['summary']['error_tainted_cell_count']}`)",
        "",
    ]

    if merged["warnings"]:
        lines.append("## Warnings")
        lines.append("")
        for w in merged["warnings"]:
            lines.append(f"- {w}")
        lines.append("")

    # Separate tables per connection mode (never blend modes).
    by_mode: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for cell in merged["cells"]:
        by_mode[cell["mode"]].append(cell)

    for mode in sorted(by_mode.keys()):
        lines.append(f"## Mode: `{mode}`")
        lines.append("")
        header = (
            "| Target | `c` | Runs (valid/total) | RPS median [min..max, IQR] | "
            "p50 ms median [min..max, IQR] | p95 ms median [min..max, IQR] | "
            "p99 ms median [min..max, IQR] | RSS KiB median [min..max, IQR] | "
            f"Errors | RPS vs `{baseline}` | Status |"
        )
        sep = "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |"
        lines.append(header)
        lines.append(sep)

        for cell in by_mode[mode]:
            if cell["error_tainted"]:
                status_label = "ERROR_TAINTED"
            elif cell["runs_valid"] == 0:
                reason = ",".join(cell["reasons"]) if cell["reasons"] else "no_valid_runs"
                status_label = f"N/A ({reason})"
            else:
                status_label = "OK"

            err_str = f"**{cell['total_errors']}** ⚠" if cell["error_tainted"] else str(cell["total_errors"])
            ratio_str = _fmt_ratio(cell["ratios_vs_baseline"].get("rps"), cell["ratio_status"])
            runs_str = f"{cell['runs_valid']}/{cell['runs_total']}"

            row = (
                f"| `{cell['target']}` | {cell['concurrency']} | {runs_str} | "
                f"{_fmt_stat(cell['stats'].get('rps'), 1)} | "
                f"{_fmt_stat(cell['stats'].get('p50_ms'), 3)} | "
                f"{_fmt_stat(cell['stats'].get('p95_ms'), 3)} | "
                f"{_fmt_stat(cell['stats'].get('p99_ms'), 3)} | "
                f"{_fmt_stat(cell['stats'].get('rss_kib'), 0)} | "
                f"{err_str} | {ratio_str} | {status_label} |"
            )
            lines.append(row)
        lines.append("")

    if merged["error_tainted_cells"]:
        lines.append("## Honesty Note")
        lines.append("")
        lines.append(
            "Comparative ratios are suppressed (`N/A`) for any cell with `errors > 0` "
            "or when the baseline cell in the same `(mode, concurrency)` slice is error-tainted or missing."
        )
        lines.append("")

    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Aggregate multi-run HTTP benchmark JSON artifacts with honesty validation."
    )
    parser.add_argument("input_files", nargs="+", help="One or more HTTP bench JSON result files.")
    parser.add_argument(
        "--baseline",
        default="isurus",
        help="Baseline target name for ratio calculations (default: isurus).",
    )
    parser.add_argument("--json-out", help="Write merged JSON output to this path.")
    parser.add_argument("--md-out", help="Write Markdown table output to this path.")
    parser.add_argument(
        "--format",
        choices=("markdown", "json", "both"),
        default="both",
        help="Format to print to stdout when output file flags are not exclusively used (default: both).",
    )
    parser.add_argument(
        "--strict-errors",
        action="store_true",
        help="Exit with status 1 if any aggregated cell is error-tainted.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    merged = merge_results(args.input_files, baseline=args.baseline)
    md = render_markdown(merged)
    js = json.dumps(merged, indent=2, sort_keys=False) + "\n"

    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(js, encoding="utf-8")

    if args.md_out:
        out_path = Path(args.md_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(md, encoding="utf-8")

    if not args.json_out and not args.md_out:
        if args.format == "markdown":
            sys.stdout.write(md)
        elif args.format == "json":
            sys.stdout.write(js)
        else:
            sys.stdout.write(md + "\n---\n\n```json\n" + js + "```\n")

    if args.strict_errors and merged["summary"]["error_tainted_cell_count"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
