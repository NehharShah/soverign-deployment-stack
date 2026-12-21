"""Discovery coverage for the H01 Verus theorem-mirror (self-sufficient
on fresh checkouts; the exhaustive mirror runs here)."""

import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

_spec = importlib.util.spec_from_file_location("verus_H01", ROOT / "scripts/verus_H01.py")
verus = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(verus)


def setUpModule():
    verus.main()


class H01Checks(unittest.TestCase):
    def test_the_kernel_self_check_runs_green(self):
        result = unittest.TextTestRunner(verbosity=0).run(
            unittest.TestLoader().loadTestsFromTestCase(verus.SelfCheck)
        )
        self.assertEqual(result.testsRun, 5)
        self.assertEqual(result.failures, [])
        self.assertEqual(result.errors, [])

    def test_the_theorem_is_named_with_its_artifact(self):
        payload = json.loads((ROOT / "target/research/issueH01/theorem-mirror.json").read_text())
        theorem = payload["theorem"]
        self.assertEqual(theorem["name"], "tightened_match_is_contained")
        self.assertIn("tests/research/verus_h01", theorem["artifact"])

    def test_the_unknown_family_refusal_is_pinned(self):
        payload = json.loads((ROOT / "target/research/issueH01/theorem-mirror.json").read_text())
        # The report carries the FRAGMENT verdict; the unknown-family
        # refusal is exercised by the kernel's canary.
        self.assertIn("IMPLEMENTATION-MONOTONICITY-JUSTIFIED", payload["fragment_verdict"])
        with self.assertRaisesRegex(verus.ModelError, "cannot justify"):
            verus.justify_implementation_monotonicity(["max_request_bytes", "max_tokens_per_second"])

    def test_the_report_records_the_maintenance_comparison(self):
        payload = json.loads((ROOT / "target/research/issueH01/theorem-mirror.json").read_text())
        instruments = [entry["instrument"] for entry in payload["maintenance_ledger"]]
        self.assertIn("verus (this evaluation)", instruments)
        self.assertIn("the #079 compiled-policy property (shipped)", instruments)

    def test_the_report_never_claims_the_implementation_is_proven(self):
        blob = json.dumps(json.loads((ROOT / "target/research/issueH01/theorem-mirror.json").read_text()))
        self.assertNotIn("PROVEN", blob)
        self.assertNotIn("ENFORCED", blob)


if __name__ == "__main__":
    unittest.main()
