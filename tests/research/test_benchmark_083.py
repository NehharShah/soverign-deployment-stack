"""Hardware-independent discovery coverage for the #083 benchmark
harness (the anti-gaming kernels and the decision-corpus precondition).
These checks NEVER count as a measurement of anything."""

import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

_spec = importlib.util.spec_from_file_location(
    "benchmark_083", ROOT / "scripts/benchmark_083.py"
)
benchmark_083 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(benchmark_083)


def setUpModule():
    # SELF-SUFFICIENT precondition (the review's CI finding: discovery
    # runs on a fresh checkout where target/ does not exist, so the
    # corpus must produce its own report before the status test runs).
    benchmark_083.main(["--self-check"])


class CrossPlatformChecks(unittest.TestCase):
    def test_the_self_check_suite_runs_green(self):
        result = unittest.TextTestRunner(verbosity=0).run(
            unittest.TestLoader().loadTestsFromTestCase(benchmark_083.SelfCheck)
        )
        self.assertGreaterEqual(result.testsRun, 12)
        self.assertEqual(result.failures, [])
        self.assertEqual(result.errors, [])

    def test_report_status_vocabulary_is_honest(self):
        allowed = {"SELF-CHECKED", "PREREQUISITES-FAILED", "PREREQUISITES-WIRED"}
        import json

        report = ROOT / "target/benchmarks/issue083-report.json"
        self.assertTrue(
            report.is_file(), "a run leaves an invalidating report (never a stale one)"
        )
        payload = json.loads(report.read_text())
        self.assertIn(payload["status"], allowed)


if __name__ == "__main__":
    unittest.main()
