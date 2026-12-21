#!/usr/bin/env python3
"""Work item R05's issue harness: the RuntimeClass/CRI adoption
requirement experiment.

- Host-side (any machine, no cluster): the requirement kernel's
  self-check (4 tests) and the report
  (target/research/issueR05/requirements.json). The comparison runs
  over RECORDED facts; no cluster needed and none claimed.
- There is NO KVM leg: the question is a recorded-facts evaluation
  (the issue's own framing). A Future cluster round would be the
  follow-up if the verdict ever flips, and would need approval-gate
  coverage recorded first (the kernel's TCB condition).
"""
from pathlib import Path
import importlib.util
import json
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "runtimeclass_R05", ROOT / "scripts/runtimeclass_R05.py"
)
r05 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(r05)

REPORT = ROOT / "target/research/issueR05/requirements.json"


class HostChecks(unittest.TestCase):
    def test_the_kernel_self_check_runs_green(self):
        result = unittest.TextTestRunner(verbosity=0).run(
            unittest.TestLoader().loadTestsFromTestCase(r05.SelfCheck)
        )
        self.assertEqual(result.testsRun, 6)
        self.assertEqual(result.failures, [])
        self.assertEqual(result.errors, [])

    def test_the_verdict_is_conditional_no_with_the_tcb_condition(self):
        payload = json.loads(REPORT.read_text())
        self.assertIn("CONDITIONAL-NO", payload["requirements"]["requirement"])
        self.assertIn("MUST cover the runtimeClass field", payload["requirements"]["requirement"])

    def test_no_limitation_was_dropped(self):
        payload = json.loads(REPORT.read_text())
        self.assertEqual(
            {v["id"] for v in payload["requirements"]["verdicts"]},
            {record["id"] for record in r05.OPERATOR_LIMITATIONS},
        )


def main(argv=None):
    rc = r05.main()
    outcome = unittest.main(argv=[sys.argv[0]], exit=False, verbosity=1).result
    if rc == 0 and outcome.wasSuccessful():
        unikernel_report = r05.main()  # keep the kernel report as the artifact
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
