"""Discovery coverage for the R04 comparison kernel (self-sufficient on
fresh checkouts: setUpModule regenerates the report)."""

import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

_spec = importlib.util.spec_from_file_location(
    "runtime_comparison_R04", ROOT / "scripts/runtime_comparison_R04.py"
)
comparison = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(comparison)


def setUpModule():
    comparison.main()


class R04Checks(unittest.TestCase):
    def test_the_kernel_self_check_suite_runs_green(self):
        result = unittest.TextTestRunner(verbosity=0).run(
            unittest.TestLoader().loadTestsFromTestCase(comparison.SelfCheck)
        )
        self.assertGreaterEqual(result.testsRun, 9)
        self.assertEqual(result.failures, [])
        self.assertEqual(result.errors, [])

    def test_the_report_carries_all_four_backends_unranked(self):
        payload = json.loads((ROOT / "target/research/issueR04/comparison.json").read_text())
        comp = payload["comparison"]
        self.assertIsNone(comp["ranking"])
        self.assertEqual({b["runtime"] for b in comp["backends"]}, {
            "Firecracker (ADR-0002 incumbent)",
            "Firecracker + WASI import variant (R01)",
            "Unikraft",
            "Nanos",
        })

    def test_the_wasi_card_keeps_the_not_in_preview1_fact(self):
        payload = json.loads((ROOT / "target/research/issueR04/comparison.json").read_text())
        wasi = next(b for b in payload["comparison"]["backends"] if "WASI" in b["runtime"])
        self.assertIn("NOT-IN-PREVIEW1", wasi["status"])

    def test_the_report_never_claims_containment_or_ranking(self):
        blob = json.dumps(json.loads((ROOT / "target/research/issueR04/comparison.json").read_text()))
        self.assertNotIn("PROVEN", blob)
        self.assertNotIn('"ranked"', blob)


if __name__ == "__main__":
    unittest.main()
