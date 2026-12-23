#!/usr/bin/env python3
"""Unit tests for merge_http_bench.py.

IMPORTANT: ALL numeric data in this file is SYNTHETIC UNIT-TEST-ONLY fixture
data created solely to verify statistical math, schema normalization, and
honesty validation logic. It does NOT represent real HTTP benchmark results.
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import merge_http_bench as mhb  # noqa: E402


class TestMergeHttpBench(unittest.TestCase):
    def _write_json(self, tmpdir: Path, name: str, payload: object) -> Path:
        path = tmpdir / name
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def test_synthetic_stats_and_ratios_simple_schema(self) -> None:
        # SYNTHETIC UNIT-TEST-ONLY DATA — not real benchmarks.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            run1 = self._write_json(
                root,
                "run1.json",
                [
                    {
                        "target": "isurus",
                        "concurrency": 16,
                        "mode": "keep-alive",
                        "rps": 1000.0,
                        "p50_ms": 1.0,
                        "p95_ms": 2.0,
                        "p99_ms": 3.0,
                        "rss_kib": 4000,
                        "errors": 0,
                    },
                    {
                        "target": "c99",
                        "concurrency": 16,
                        "mode": "keep-alive",
                        "rps": 2000.0,
                        "p50_ms": 0.5,
                        "p95_ms": 1.0,
                        "p99_ms": 1.5,
                        "rss_kib": 2000,
                        "errors": 0,
                    },
                ],
            )
            run2 = self._write_json(
                root,
                "run2.json",
                [
                    {
                        "target": "isurus",
                        "concurrency": 16,
                        "mode": "keep-alive",
                        "rps": 1200.0,
                        "p50_ms": 1.2,
                        "p95_ms": 2.4,
                        "p99_ms": 3.6,
                        "rss_kib": 4200,
                        "errors": 0,
                    },
                    {
                        "target": "c99",
                        "concurrency": 16,
                        "mode": "keep-alive",
                        "rps": 2200.0,
                        "p50_ms": 0.6,
                        "p95_ms": 1.2,
                        "p99_ms": 1.8,
                        "rss_kib": 2100,
                        "errors": 0,
                    },
                ],
            )
            run3 = self._write_json(
                root,
                "run3.json",
                [
                    {
                        "target": "isurus",
                        "concurrency": 16,
                        "mode": "keep-alive",
                        "rps": 1400.0,
                        "p50_ms": 1.4,
                        "p95_ms": 2.8,
                        "p99_ms": 4.2,
                        "rss_kib": 4400,
                        "errors": 0,
                    },
                    {
                        "target": "c99",
                        "concurrency": 16,
                        "mode": "keep-alive",
                        "rps": 2400.0,
                        "p50_ms": 0.7,
                        "p95_ms": 1.4,
                        "p99_ms": 2.1,
                        "rss_kib": 2200,
                        "errors": 0,
                    },
                ],
            )

            merged = mhb.merge_results([run1, run2, run3], baseline="isurus")
            by_target = {c["target"]: c for c in merged["cells"]}

            isurus = by_target["isurus"]
            self.assertEqual(isurus["runs_valid"], 3)
            self.assertFalse(isurus["error_tainted"])
            self.assertAlmostEqual(isurus["stats"]["rps"]["median"], 1200.0)
            self.assertAlmostEqual(isurus["stats"]["rps"]["min"], 1000.0)
            self.assertAlmostEqual(isurus["stats"]["rps"]["max"], 1400.0)
            # q1=1100, q3=1300 => iqr=200
            self.assertAlmostEqual(isurus["stats"]["rps"]["iqr"], 200.0)
            self.assertAlmostEqual(isurus["ratios_vs_baseline"]["rps"], 1.0)

            c99 = by_target["c99"]
            self.assertEqual(c99["ratio_status"], "ok")
            self.assertAlmostEqual(c99["ratios_vs_baseline"]["rps"], 2200.0 / 1200.0)
            self.assertAlmostEqual(c99["ratios_vs_baseline"]["p50_ms"], 0.6 / 1.2)
            self.assertAlmostEqual(c99["ratios_vs_baseline"]["rss_kib"], 2100.0 / 4200.0)

            md = mhb.render_markdown(merged)
            self.assertIn("Mode: `keep-alive`", md)
            self.assertIn("1.83x", md)

    def test_synthetic_http_bench_schema_and_error_taint_suppression(self) -> None:
        # SYNTHETIC UNIT-TEST-ONLY DATA — not real benchmarks.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            artifact = self._write_json(
                root,
                "artifact.json",
                {
                    "meta": {
                        "platform": "unit-test-host",
                        "mode": "fixed_requests",
                        "requests": 1000,
                    },
                    "results": [
                        {
                            "target": "isurus",
                            "connection_mode": "close",
                            "c": 1,
                            "req_per_s": 500.0,
                            "p50_ms": 2.0,
                            "p95_ms": 4.0,
                            "p99_ms": 6.0,
                            "max_ms": 8.0,
                            "rss_peak_kib": 3500,
                            "error_requests": 0,
                            "non_2xx_requests": 0,
                        },
                        {
                            "target": "rust-std",
                            "connection_mode": "close",
                            "c": 1,
                            "req_per_s": 900.0,
                            "p50_ms": 1.1,
                            "p95_ms": 2.0,
                            "p99_ms": 3.0,
                            "rss_peak_kib": 1800,
                            "error_requests": 2,
                            "non_2xx_requests": 1,
                        },
                        {
                            "target": "go-nethttp",
                            "connection_mode": "close",
                            "c": 1,
                            "req_per_s": None,
                            "status": "missing_toolchain",
                        },
                    ],
                },
            )

            merged = mhb.merge_results([artifact], baseline="isurus")
            self.assertEqual(merged["summary"]["error_tainted_cell_count"], 1)
            by_target = {c["target"]: c for c in merged["cells"]}

            rust = by_target["rust-std"]
            self.assertTrue(rust["error_tainted"])
            self.assertEqual(rust["total_errors"], 3)
            self.assertEqual(rust["ratio_status"], "target_error_tainted")
            self.assertIsNone(rust["ratios_vs_baseline"]["rps"])

            go = by_target["go-nethttp"]
            self.assertEqual(go["runs_valid"], 0)
            self.assertEqual(go["reasons"], ["missing_toolchain"])
            self.assertEqual(go["ratio_status"], "target_na")

            md = mhb.render_markdown(merged)
            self.assertIn("ERROR_TAINTED", md)
            self.assertIn("N/A (target_error_tainted)", md)
            self.assertIn("N/A (missing_toolchain)", md)

    def test_synthetic_baseline_error_tainted_suppresses_all_ratios(self) -> None:
        # SYNTHETIC UNIT-TEST-ONLY DATA — not real benchmarks.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            f = self._write_json(
                root,
                "bad_base.json",
                [
                    {
                        "target": "isurus",
                        "concurrency": 64,
                        "mode": "keep-alive",
                        "rps": 100.0,
                        "p50_ms": 5.0,
                        "p95_ms": 10.0,
                        "p99_ms": 15.0,
                        "rss_kib": 5000,
                        "errors": 1,
                    },
                    {
                        "target": "c99",
                        "concurrency": 64,
                        "mode": "keep-alive",
                        "rps": 800.0,
                        "p50_ms": 0.8,
                        "p95_ms": 1.6,
                        "p99_ms": 2.4,
                        "rss_kib": 1500,
                        "errors": 0,
                    },
                ],
            )
            merged = mhb.merge_results([f], baseline="isurus")
            by_target = {c["target"]: c for c in merged["cells"]}
            self.assertEqual(by_target["isurus"]["ratio_status"], "baseline_error_tainted")
            self.assertEqual(by_target["c99"]["ratio_status"], "baseline_error_tainted")
            self.assertIsNone(by_target["c99"]["ratios_vs_baseline"]["rps"])

    def test_synthetic_configurable_baseline_and_mode_separation(self) -> None:
        # SYNTHETIC UNIT-TEST-ONLY DATA — not real benchmarks.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            f = self._write_json(
                root,
                "modes.json",
                [
                    {
                        "target": "c99",
                        "concurrency": 16,
                        "mode": "keep-alive",
                        "rps": 2000.0,
                        "p50_ms": 0.5,
                        "p95_ms": 1.0,
                        "p99_ms": 1.5,
                        "rss_kib": 1500,
                        "errors": 0,
                    },
                    {
                        "target": "isurus",
                        "concurrency": 16,
                        "mode": "keep-alive",
                        "rps": 1000.0,
                        "p50_ms": 1.0,
                        "p95_ms": 2.0,
                        "p99_ms": 3.0,
                        "rss_kib": 3000,
                        "errors": 0,
                    },
                    {
                        "target": "isurus",
                        "concurrency": 16,
                        "mode": "close",
                        "rps": 400.0,
                        "p50_ms": 2.5,
                        "p95_ms": 5.0,
                        "p99_ms": 7.5,
                        "rss_kib": 3100,
                        "errors": 0,
                    },
                ],
            )
            merged = mhb.merge_results([f], baseline="c99")
            lookup = {(c["mode"], c["target"]): c for c in merged["cells"]}
            self.assertAlmostEqual(lookup[("keep-alive", "isurus")]["ratios_vs_baseline"]["rps"], 0.5)
            # In close mode, c99 is missing, so ratio MUST NOT leak from keep-alive.
            self.assertEqual(lookup[("close", "isurus")]["ratio_status"], "baseline_missing")
            self.assertIsNone(lookup[("close", "isurus")]["ratios_vs_baseline"]["rps"])

    def test_conflicting_meta_warning_and_cli_strict_errors(self) -> None:
        # SYNTHETIC UNIT-TEST-ONLY DATA — not real benchmarks.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            f1 = self._write_json(
                root,
                "host_a.json",
                {
                    "meta": {"platform": "linux-host-A", "requests": 1000},
                    "results": [
                        {
                            "target": "isurus",
                            "concurrency": 1,
                            "mode": "keep-alive",
                            "rps": 500.0,
                            "p50_ms": 1.0,
                            "p95_ms": 2.0,
                            "p99_ms": 3.0,
                            "rss_kib": 3000,
                            "errors": 0,
                        }
                    ],
                },
            )
            f2 = self._write_json(
                root,
                "host_b.json",
                {
                    "meta": {"platform": "linux-host-B", "requests": 1000},
                    "results": [
                        {
                            "target": "isurus",
                            "concurrency": 1,
                            "mode": "keep-alive",
                            "rps": 600.0,
                            "p50_ms": 0.9,
                            "p95_ms": 1.8,
                            "p99_ms": 2.7,
                            "rss_kib": 3050,
                            "errors": 2,
                        }
                    ],
                },
            )
            json_out = root / "merged.json"
            md_out = root / "merged.md"
            rc = mhb.main([str(f1), str(f2), "--json-out", str(json_out), "--md-out", str(md_out), "--strict-errors"])
            self.assertEqual(rc, 1)
            data = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertTrue(any("conflicting meta.platform" in w for w in data["warnings"]))
            md = md_out.read_text(encoding="utf-8")
            self.assertIn("## Warnings", md)


if __name__ == "__main__":
    unittest.main()
