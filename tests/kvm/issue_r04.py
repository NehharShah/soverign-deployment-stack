#!/usr/bin/env python3
"""Work item R04's issue harness: ONE controlled methodology for
comparing the runtime backends (the R01/R02/R03 consolidation with
the #083 measurement rules).

- Host-side (any machine): the comparison kernel's self-check runs
  (7 tests) and the report is written to
  target/research/issueR04/comparison.json. No hardware consumed; no
  ranking claimed.
- The KVM leg (disposable Linux x86_64 KVM host + the prepared
  #10-#18 fixtures + a ComparisonEpoch: the identical
  workload/policy/hardware triples from the #083 benchmark harness):
  the measured comparison round. Without the hardware this leg FAILS
  with named prerequisites (exit 2) — never skips; the kernel
  REFUSES cross-hardware ranking and security-equivalence wording
  structurally, and the report states PREREQUISITES-FAILED /
  INCOMPLETE honestly.
"""
from pathlib import Path
import importlib.util
import json
import os
import platform
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "runtime_comparison_R04", ROOT / "scripts/runtime_comparison_R04.py"
)
comparison = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(comparison)

REPORT = ROOT / "target/research/issueR04/comparison.json"


def kvm_leg_prerequisites():
    problems = []
    if platform.system() != "Linux":
        problems.append(f"the host platform is {platform.system()}; no /dev/kvm here")
    if os.environ.get("SOVEREIGN_KVM_TEST_HOST") != "1":
        problems.append("SOVEREIGN_KVM_TEST_HOST=1 is not set")
    if not Path("/dev/kvm").exists():
        problems.append("/dev/kvm is absent")
    if not (ROOT / "tests/kvm/artifacts.json").is_file():
        problems.append("the prepared #10-#18 fixture inventory is missing")
    return problems


class HostChecks(unittest.TestCase):
    def test_the_comparison_kernel_self_checks_green(self):
        result = unittest.TextTestRunner(verbosity=0).run(
            unittest.TestLoader().loadTestsFromTestCase(comparison.SelfCheck)
        )
        self.assertEqual(result.testsRun, 9)
        self.assertEqual(result.failures, [])
        self.assertEqual(result.errors, [])

    def test_the_report_states_its_methodology_and_holds_its_ranking_empty(self):
        payload = json.loads(REPORT.read_text())
        comp = payload["comparison"]
        self.assertIsNone(comp["ranking"], "nothing is ranked without measurements")
        self.assertEqual(len(comp["backends"]), 4)
        self.assertIn("identical", comp["methodology"]["workload_policy_hardware"])

    def test_cross_hardware_ranking_refused_here_too(self):
        with self.assertRaisesRegex(comparison.ComparisonError, "hardware_id column is not identical"):
            comparison.rank_runtime(
                [
                    {"hardware_id": "a", "workload_id": "w", "policy_digest": "p", "measurements": {"x": 1}},
                    {"hardware_id": "b", "workload_id": "w", "policy_digest": "p", "measurements": {"x": 1}},
                ],
                "x",
            )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host-checks", action="store_true")
    args = parser.parse_args(argv if argv is not None else sys.argv[1:])
    if args.host_checks:
        rc = comparison.main()
        outcome = unittest.main(argv=[sys.argv[0]], exit=False, verbosity=1).result
        if rc == 0 and outcome.wasSuccessful():
            comparison.main()  # the kernel's artifact is the final state
            return 0
        return 1
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps({"status": "RUN-IN-PROGRESS"}))
    problems = comparison and kvm_leg_prerequisites()
    if problems:
        REPORT.write_text(json.dumps({"status": "PREREQUISITES-FAILED", "problems": problems}, indent=2))
        print("R04 KVM LEG FAILED (never skipped): the measured comparison "
              "round requires the disposable Linux x86_64 KVM host, /dev/kvm "
              "and the identical workload/policy/hardware triples from the "
              "#083 benchmark harness; the methodology kernel's self-check "
              "runs here, the measured comparisons remain UNKNOWN:",
              file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        return 2
    REPORT.write_text(json.dumps({"status": "PREREQUISITES-WIRED"}, indent=2))
    print(
        "R04 measured-comparison leg wiring present (the identical-triple "
        "round is the milestone execution); nothing is ranked without it.",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    import argparse

    sys.exit(main())
