"""Discovery coverage for the H03 confidential-computing roadmap
kernel (self-sufficient on fresh checkouts)."""

import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

_spec = importlib.util.spec_from_file_location(
    "confcompute_H03", ROOT / "scripts/confcompute_H03.py"
)
h03 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(h03)


REPORT = ROOT / "target/research/issueH03/roadmap.json"


def setUpModule():
    # Self-sufficient WITHOUT the kernel's unittest.main (calling it
    # re-discovers this corpus and recurses): build the report
    # artifact directly from the kernel's roadmap builder.
    if not REPORT.is_file():
        REPORT.parent.mkdir(parents=True, exist_ok=True)
        REPORT.write_text(json.dumps({"roadmap": h03.build_roadmap(), "status": "SELF-CHECKED"}, indent=2))


class H03Checks(unittest.TestCase):
    def test_the_kernel_self_check_runs_green(self):
        result = unittest.TextTestRunner(verbosity=0).run(
            unittest.TestLoader().loadTestsFromTestCase(h03.SelfCheck)
        )
        self.assertEqual(result.testsRun, 5)
        self.assertEqual(result.failures, [])
        self.assertEqual(result.errors, [])

    def test_the_roadmap_separates_v0_from_the_platforms(self):
        payload = json.loads((ROOT / "target/research/issueH03/roadmap.json").read_text())
        roadmap = payload["roadmap"]
        self.assertIn("HOST is trusted", roadmap["v0_split"]["assumption"])
        self.assertEqual(
            {p["platform"] for p in roadmap["platforms"]},
            {"TDX", "SEV-SNP", "GPU (possible)"},
        )

    def test_the_traps_are_recorded_as_not_solved(self):
        payload = json.loads((ROOT / "target/research/issueH03/roadmap.json").read_text())
        roadmap = payload["roadmap"]
        blob = json.dumps(roadmap["traps_not_solved"])
        for trap in ("REPLAY", "measured TCB", "INV-001"):
            self.assertIn(trap, blob)

    def test_the_report_never_claims_proven(self):
        blob = json.dumps(json.loads((ROOT / "target/research/issueH03/roadmap.json").read_text()))
        self.assertNotIn("PROVEN", blob)
        self.assertNotIn("ENFORCED", blob)
        self.assertNotIn("hardware branding", blob)


if __name__ == "__main__":
    unittest.main()
