"""Hardware-independent discovery coverage for the #210 Gate-2
comparison harness (the asymmetry-aware identical-authority wrapper,
the mandatory per-profile fields, the honest NOT_RUN accounting).
These checks NEVER count as a measurement of anything."""

import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

_spec = importlib.util.spec_from_file_location(
    "benchmark_210", ROOT / "scripts/benchmark_210.py"
)
benchmark_210 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(benchmark_210)


def setUpModule():
    # SELF-SUFFICIENT precondition (the #083 review CI finding: discovery
    # runs on a fresh checkout where target/ does not exist, so the
    # corpus must produce its own report before the status test runs).
    # Invoked directly — NOT via main(["--self-check"]): a nested
    # unittest.main would re-load this corpus module against the
    # RUN-IN-PROGRESS report and recurse.
    import json

    report = benchmark_210.REPORT
    report.parent.mkdir(parents=True, exist_ok=True)
    result = unittest.TextTestRunner(verbosity=0).run(
        unittest.TestLoader().loadTestsFromTestCase(benchmark_210.SelfCheck)
    )
    status = {
        "status": "SELF-CHECKED" if result.wasSuccessful() else "SELF-CHECK-FAILED",
        "tests_run": result.testsRun,
        "failures": len(result.failures),
        "errors": len(result.errors),
    }
    report.write_text(json.dumps(status, indent=2))


class CrossPlatformChecks(unittest.TestCase):
    def test_the_self_check_suite_runs_green(self):
        result = unittest.TextTestRunner(verbosity=0).run(
            unittest.TestLoader().loadTestsFromTestCase(benchmark_210.SelfCheck)
        )
        self.assertGreaterEqual(result.testsRun, 12)
        self.assertEqual(result.failures, [])
        self.assertEqual(result.errors, [])

    def test_report_status_vocabulary_is_honest(self):
        allowed = {"SELF-CHECKED", "PREREQUISITES-FAILED", "PREREQUISITES-WIRED"}
        import json

        report = ROOT / "target/benchmarks/issue210-report.json"
        self.assertTrue(report.exists())
        payload = json.loads(report.read_text())
        self.assertIn(payload["status"], allowed)

    def test_the_kernel_reuse_is_import_not_copy(self):
        text = (ROOT / "scripts/benchmark_210.py").read_text()
        self.assertIn("from benchmark_083 import", text)
        self.assertIn("decisions_agree_with_asymmetries", text)
        # no copy-paste of the kernel bodies: the percentiles and the
        # anti-gaming gauge are imported, and the file defines no
        # second percentile implementation
        self.assertNotIn("def nearest_rank_percentile", text)
        self.assertNotIn("def run_window_effective", text)
        self.assertNotIn("def decisions_agree(", text)


if __name__ == "__main__":
    unittest.main()
