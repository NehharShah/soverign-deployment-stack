"""Discovery coverage for the H02 seL4/capDL mapping study
(self-sufficient on fresh checkouts)."""

import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

_spec = importlib.util.spec_from_file_location("sel4_H02", ROOT / "scripts/sel4_H02.py")
sel4 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sel4)


def setUpModule():
    sel4.main()


class H02Checks(unittest.TestCase):
    def test_the_kernel_self_check_runs_green(self):
        result = unittest.TextTestRunner(verbosity=0).run(
            unittest.TestLoader().loadTestsFromTestCase(sel4.SelfCheck)
        )
        self.assertEqual(result.testsRun, 4)
        self.assertEqual(result.failures, [])
        self.assertEqual(result.errors, [])

    def test_the_mapping_class_actually_splits(self):
        mapping = sel4.build_mapping()["mapping"]
        rooted = {m["element"] for m in mapping if m["kernel_expressible"]}
        broker = {m["element"] for m in mapping if not m["kernel_expressible"]}
        self.assertTrue(rooted and broker, "the study must distinguish the two worlds")
        # The broker side names the BUSINESS operations explicitly.
        self.assertTrue(any("policy decisions" in element for element in broker))

    def test_the_transfer_guard_holds_through_the_report_path(self):
        with self.assertRaisesRegex(sel4.StudyError, "proof obligation"):
            sel4.check_no_transfer("seL4 proves the policy decisions")
        # The dead-anchor class (the review's HIGH): the capDL/http/sql
        # branches must fire on lowered text too.
        with self.assertRaisesRegex(sel4.StudyError, "cover"):
            sel4.check_no_transfer("capDL covers the business operations")

    def test_the_report_is_written_and_never_claims_proven(self):
        payload = json.loads((ROOT / "target/research/issueH02/mapping.json").read_text())
        self.assertIn(payload["status"], {"SELF-CHECKED", "FAILED"})
        blob = json.dumps(payload)
        self.assertNotIn("PROVEN", blob)
        self.assertNotIn("ENFORCED", blob)


if __name__ == "__main__":
    unittest.main()
