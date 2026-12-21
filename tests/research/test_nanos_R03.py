"""Hardware-independent discovery coverage for the R03 Nanos mapping
experiment (the boundary-profile comparison; never a containment
test). Self-sufficient on fresh checkouts: setUpModule regenerates the
kernel report before the status test runs."""

import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

_spec = importlib.util.spec_from_file_location(
    "nanos_R03", ROOT / "scripts/nanos_R03.py"
)
nanos = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(nanos)


def setUpModule():
    nanos.main()


class R03MappingChecks(unittest.TestCase):
    def test_the_self_check_suite_runs_green(self):
        result = unittest.TextTestRunner(verbosity=0).run(
            unittest.TestLoader().loadTestsFromTestCase(nanos.SelfCheck)
        )
        self.assertEqual(result.testsRun, 5)
        self.assertEqual(result.failures, [])
        self.assertEqual(result.errors, [])

    def test_the_refusal_canaries_pinned_by_the_kernel_hold(self):
        with self.assertRaisesRegex(nanos.BoundaryError, "single.process model"):
            nanos.profile_candidate(
                {
                    **nanos.NANOS_FACTS,
                    "process_model": "single-process model is the containment guarantee",
                }
            )

    def test_every_boundary_requirement_is_scored(self):
        profile = nanos.profile_candidate(nanos.NANOS_FACTS)
        scored = profile["scored_boundary_requirements"]
        for requirement in nanos.BOUNDARY_REQUIREMENTS:
            self.assertIn(requirement, scored)

    def test_the_report_is_written_and_honest(self):
        report = ROOT / "target/research/issueR03/profile.json"
        self.assertTrue(report.is_file(), "the run leaves its profile report")
        payload = json.loads(report.read_text())
        self.assertIn(payload["status"], {"SELF-CHECKED", "FAILED"})

    def test_the_report_never_claims_containment(self):
        blob = json.dumps(
            json.loads((ROOT / "target/research/issueR03/profile.json").read_text())
        )
        for banned in ("PROVEN", "ENFORCED", "is safer", "prevents compromise"):
            self.assertNotIn(banned, blob)


if __name__ == "__main__":
    unittest.main()
