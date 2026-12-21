"""Hardware-independent discovery coverage for the R01 WASI mapping
experiment (the boundary-table comparison; never a containment test)."""

import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

_spec = importlib.util.spec_from_file_location(
    "wasi_adapter_R01", ROOT / "scripts/wasi_adapter_R01.py"
)
wasi = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(wasi)


def setUpModule():
    # SELF-SUFFICIENT precondition: a fresh CI checkout has no target/
    # report, so the corpus produces its own before the status test.
    wasi.main()


class R01MappingChecks(unittest.TestCase):
    def test_the_self_check_suite_runs_green(self):
        result = unittest.TextTestRunner(verbosity=0).run(
            unittest.TestLoader().loadTestsFromTestCase(wasi.SelfCheck)
        )
        self.assertEqual(result.testsRun, 3)
        self.assertEqual(result.failures, [])
        self.assertEqual(result.errors, [])

    def test_every_import_has_an_upstream_requirement_recorded(self):
        for item in wasi.import_surface():
            self.assertTrue(
                item.requirement.strip(),
                f"{item.name} lacks the adapter requirement the issue requires",
            )
            self.assertIn(item.status, wasi.STATUSES)

    def test_the_ambient_gaps_are_named(self):
        summary = wasi.summarize(wasi.import_surface())
        self.assertEqual(
            summary["ambient_gaps"],
            ["environ_get / args_get", "clock_time_get (realtime)"],
        )

    def test_the_report_is_written_and_honest(self):
        import json

        report = ROOT / "target/research/issueR01/mapping.json"
        self.assertTrue(report.is_file(), "a run leaves its mapping report")
        payload = json.loads(report.read_text())
        self.assertIn(payload["status"], {"SELF-CHECKED", "FAILED"})

    def test_the_report_never_claims_containment(self):
        import json

        payload = json.loads(
            (ROOT / "target/research/issueR01/mapping.json").read_text()
        )
        blob = json.dumps(payload)
        self.assertNotIn("PROVEN", blob, "the table experiment is not containment proof")
        self.assertNotIn("ENFORCED", blob, "the table experiment enforces nothing at runtime")


if __name__ == "__main__":
    unittest.main()
