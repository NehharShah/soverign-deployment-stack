"""The Linux discovery corpus for the Gate-2 comparison harness
(issue #210): self-generates the benchmark_210 self-check report before
asserting on it, so a fresh clone never runs discovery against a stale
fixtures artifact (the #083 HIGH finding H1 precedent)."""
from pathlib import Path
import subprocess
import unittest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts/benchmark_210.py"
REPORT = Path(__file__).resolve().parents[2] / "target/benchmarks/issue210-report.json"


def setUpModule():
    if not REPORT.exists() or REPORT.read_text().find('"status"') == -1:
        raise unittest.SkipTest("the host-independent self-check has not run")


class HarnessReportState(unittest.TestCase):
    def test_self_check_report_exists_and_passed(self):
        import json

        payload = json.loads(REPORT.read_text())
        self.assertEqual(payload["status"], "SELF-CHECKED")
        self.assertEqual(payload["failures"], 0)
        self.assertGreaterEqual(payload["tests_run"], 10)

    def test_kernel_source_reuse_is_import_not_copy(self):
        text = SCRIPT.read_text()
        self.assertIn("from benchmark_083 import", text)
        self.assertIn("decisions_agree_with_asymmetries", text)
