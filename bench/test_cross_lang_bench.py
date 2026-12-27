#!/usr/bin/env python3
"""Unit tests for the fairness rules in cross_lang_bench.py. No compilers needed."""

from __future__ import annotations

import argparse
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cross_lang_bench as clb  # noqa: E402

ARGS = argparse.Namespace(isurus="isurus", cc="zig cc", cxx="c++", rustc="rustc", go="go")


class TestFairness(unittest.TestCase):
    def test_every_workload_exists_in_every_language(self) -> None:
        for name in clb.DEFAULT_WORKLOADS:
            for spec in clb.LANGUAGE_SPECS.values():
                src = clb.DEFAULT_SRC_DIR / f"{name}.{spec.ext}"
                self.assertTrue(src.is_file(), src)

    def test_go_keeps_inlining_enabled(self) -> None:
        for opt in clb.OPT_PROFILES:
            self.assertNotIn("-l", " ".join(clb.LANGUAGE_SPECS["go"].compile_args(ARGS, opt)))

    def test_checked_rust_only_adds_overflow_checks(self) -> None:
        plain = clb.LANGUAGE_SPECS["rust"].compile_args(ARGS, "O2")
        checked = clb.LANGUAGE_SPECS["rust-checked"].compile_args(ARGS, "O2")
        self.assertEqual(checked, [*plain, "-C", "overflow-checks=on"])

    def test_zig_targets_baseline_cpu_for_c_and_isurus(self) -> None:
        self.assertIn("-mcpu=baseline", clb.LANGUAGE_SPECS["c99"].compile_args(ARGS, "O2"))
        self.assertNotIn("-mcpu=baseline", clb.LANGUAGE_SPECS["cxx"].compile_args(ARGS, "O2"))
        with mock.patch.dict(clb.os.environ, {"ISURUS_CC_FLAGS": "-DX"}):
            env = clb.isurus_env("zig cc")
        self.assertEqual((env["CC"], env["ISURUS_CC_FLAGS"]), ("zig", "-DX -mcpu=baseline"))

    def test_runs_are_interleaved_and_warmup_is_discarded(self) -> None:
        langs = {l: {"compile_ok": True, "binary": l} for l in ("a", "b")}
        order: list[str] = []

        def fake_run(binary: Path, _timeout: int) -> tuple[int, float, str, str]:
            order.append(str(binary))
            return 0, float(len(order)), "ok", ""

        with mock.patch.object(clb, "run_binary", fake_run), mock.patch.object(
            clb, "measure_peak_kib", return_value=None
        ):
            clb.run_interleaved(langs, warmup=1, runs=2, timeout_s=1)
        self.assertEqual(order, ["a", "b", "b", "a", "a", "b"])
        self.assertEqual(langs["a"]["runs_ms"], [4.0, 5.0])

    @unittest.skipUnless(sys.platform.startswith(("linux", "win")), "peak memory unsupported")
    def test_peak_memory_is_the_childs_own(self) -> None:
        ballast = bytearray(200 * 1024 * 1024)
        ballast[::4096] = b"x" * len(ballast[::4096])
        cmd = [clb.os.environ["COMSPEC"], "/c", "exit"] if clb.os.name == "nt" else ["/bin/sleep", "0.2"]
        peak = clb.measure_peak_kib(cmd, 10)
        self.assertIsNotNone(peak)
        self.assertLess(peak, 100 * 1024)


if __name__ == "__main__":
    unittest.main()
