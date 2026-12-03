#!/usr/bin/env python3
"""Work item R04: ONE controlled methodology for comparing the runtime
backend candidates — the consolidation of R01/R02/R03 under the same
measurement rules the benchmark issue (#083) defined.

The methodology (enforced, not narrated):

1. IDENTICAL workload/policy/hardware: a performance comparison row
   exists only when every compared backend's measurement declares the
   SAME workload id, the SAME policy digest and the SAME hardware id.
2. NO CROSS-HARDWARE RANKING: ranking entries measured on different
   hardware REFUSES (rank_runtime()) — the single most common
   benchmark dishonesty.
3. NO SECURITY-EQUIVALENCE CLAIMS: the comparison NEVER produces a
   security verdict; the security column carries each candidate's
   boundary profile (from the R02/R03 kernels; the R01 import-table
   verdict for the WASI variant), and any row trying to word a
   performance delta as a security equivalence is refused by the same
   safety-word discipline the R-series kernels use.
4. Raw measurements are PUBLISHED as recorded (all rows, all runs,
   failures included) — the #083 discipline without exceptions — and
   missing rows make the comparison INCOMPLETE, never a pass.

The backends consolidated here: the ADR-0002 incumbent
(Firecracker + the #10-#18 boundary; evidence-backed), the WASI
adapter variant (R01's import-table verdict — an import-boundary
delta, NOT a replacement guest), Unikraft (R02's scored profile) and
Nanos (R03's scored profile). Hardware measurements remain UNKNOWN
until the #083 benchmark leg executes; NOTHING is ranked without
them.

INV-001/002/005/008/009/010/014.
"""
from pathlib import Path
import importlib.util
import json
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "target/research/issueR04/comparison.json"


class ComparisonError(Exception):
    """A methodology-contract violation."""


def _load(name, script):
    spec = importlib.util.spec_from_file_location(name, ROOT / script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


unikraft = _load("unikraft_R02", "scripts/unikraft_R02.py")
nanos = _load("nanos_R03", "scripts/nanos_R03.py")

WASI_IMPORT_VERDICT = {
    "kind": "import-boundary delta (R01)",
    "runtime": "Firecracker + a WASI import variant",
    "surface": "preview1 import table mapped onto the contract",
    "ambient_gaps": ["environ_get / args_get", "clock_time_get (realtime)"],
    "NOT-IN-PREVIEW1": (
        "no dial-by-address import exists in preview1 (the socket surface "
        "is exactly sock_accept/sock_recv/sock_send/sock_shutdown, "
        "upstream-verified); a host module adding one would CREATE the "
        "ambient authority the boundary forbids"
    ),
    "boundary_change": "NONE — the guest/host split unchanged",
}

SAFETY_CLAIM_PATTERNS = (
    r"(?<!not )\bsafer\b",
    r"\bsecurity equivalent\b",
    r"\bsecurity-equivalent\b",
    r"\bsame security\b",
    r"\bequally secure\b",
    r"\binherits the .{0,20}security\b",
)


def comparison_report():
    """The consolidated comparison with nothing ranked and nothing
    claimed security-equivalent."""
    uk = unikraft.profile_candidate(unikraft.UNIKRAFT_FACTS)
    ns = nanos.profile_candidate(nanos.NANOS_FACTS)
    return {
        "methodology": {
            "workload_policy_hardware": "identical triples REQUIRED per row (the #083 rule)",
            "raw_measurements": "all rows, all runs, failures included; missing rows = INCOMPLETE",
            "security_column": "boundary PROFILE only — never a verdict",
        },
        "backends": [
            {
                "runtime": "Firecracker (ADR-0002 incumbent)",
                "status": "the recorded candidate; containment suites #10-#18/#44-#48",
                "hardware_measurements": "UNKNOWN-UPTO-BENCHMARK-ROUND",
            },
            {
                "runtime": "Firecracker + WASI import variant (R01)",
                "status": WASI_IMPORT_VERDICT,
                "hardware_measurements": "UNKNOWN-UPTO-BENCHMARK-ROUND",
            },
            {"runtime": "Unikraft", "status": uk, "hardware_measurements": "UNKNOWN-UPTO-BENCHMARK-ROUND"},
            {"runtime": "Nanos", "status": ns, "hardware_measurements": "UNKNOWN-UPTO-BENCHMARK-ROUND"},
        ],
        "ranking": None,
    }


def rank_runtime(rows, metric):
    """Rank measured rows — REFUSES unless every row declares the FULL
    identical triple (workload id AND policy digest AND hardware id —
    the review demonstrated the hardware-only check ranking
    different-workload rows silently) and every row has the metric.
    NOTE (directionality disclosed): the sort is ASCENDING — valid for
    lower-is-better metrics (startup/latency); a throughput row must
    not be fed to this ranking without inversion, which stays the
    caller's declared decision."""
    if not rows:
        raise ComparisonError("there is nothing to rank")
    for field in ("workload_id", "policy_digest", "hardware_id"):
        values = {row.get(field) for row in rows}
        if len(values) != 1 or None in values:
            raise ComparisonError(
                f"RANKING REFUSED: the {field} column is not identical "
                f"across the rows ({sorted(v for v in values if v)}) — "
                "performance is only comparable on the identical "
                "workload/policy/hardware triple"
            )
    try:
        return sorted(rows, key=lambda row: row["measurements"][metric])
    except (KeyError, TypeError) as error:
        raise ComparisonError(f"a row lacks the metric: {error}") from error


def check_no_security_equivalence(rows):
    lowered = json.dumps(rows).lower()
    for pattern in SAFETY_CLAIM_PATTERNS:
        # re.search DIRECTLY: the earlier substring pre-check stripped
        # only word-boundaries, making both the lookbehind and the
        # flexible-width patterns DEAD ("(?<!not )safer" never occurs
        # as literal text) while the evidence claimed such wordings
        # raise — the review demonstrated "is safer" flowing through.
        if re.search(pattern, lowered):
            raise ComparisonError(
                f"a performance column worded as a security equivalence (/{pattern}/)"
            )


class SelfCheck(unittest.TestCase):
    def test_the_report_consolidates_all_four_backends(self):
        report = comparison_report()
        self.assertEqual(len(report["backends"]), 4)
        self.assertIsNone(report["ranking"], "nothing is ranked without measurements")
        for backend in report["backends"]:
            self.assertEqual(backend["hardware_measurements"], "UNKNOWN-UPTO-BENCHMARK-ROUND")

    def _row(self, hardware="runner-a", workload="w1", policy="p1", startup=1.0):
        return {
            "hardware_id": hardware,
            "workload_id": workload,
            "policy_digest": policy,
            "measurements": {"startup_s": startup},
        }

    def test_cross_hardware_ranking_is_refused(self):
        rows = [self._row(hardware="runner-a"), self._row(hardware="runner-b")]
        with self.assertRaisesRegex(ComparisonError, "hardware_id column is not identical"):
            rank_runtime(rows, "startup_s")

    def test_a_full_identical_triple_is_rankable(self):
        rows = [self._row(startup=2.0), self._row(startup=1.0)]
        ranked = rank_runtime(rows, "startup_s")
        self.assertEqual(ranked[0]["measurements"]["startup_s"], 1.0)

    def test_cross_workload_ranking_is_refused(self):
        # HIGH-2's sibling: same hardware, different workload — the
        # triple check must refuse it too.
        rows = [self._row(), self._row(workload="w2")]
        with self.assertRaisesRegex(ComparisonError, "workload_id column is not identical"):
            rank_runtime(rows, "startup_s")

    def test_cross_policy_ranking_is_refused(self):
        rows = [self._row(), self._row(policy="p2")]
        with self.assertRaisesRegex(ComparisonError, "policy_digest column is not identical"):
            rank_runtime(rows, "startup_s")

    def test_three_different_hardware_ids_throw_naming_them(self):
        rows = [self._row(hardware=f"runner-{n}") for n in "abc"]
        with self.assertRaisesRegex(ComparisonError, "runner-"):
            rank_runtime(rows, "startup_s")

    def test_a_metric_missing_row_fails(self):
        rows = [self._row() | {"measurements": {}}, self._row(startup=1.0)]
        with self.assertRaisesRegex(ComparisonError, "lacks the metric"):
            rank_runtime(rows, "startup_s")

    def test_security_equivalence_wording_is_refused(self):
        rows = [
            {"runtime": "A", "security": "equally secure as B, faster"},
            {"runtime": "B", "security": "boundary profile"},
        ]
        with self.assertRaisesRegex(ComparisonError, "security equivalence"):
            check_no_security_equivalence(rows)
        # The R-series core banned word, through the SAME flow (the
        # review demonstrated "is safer" flowing through the dead
        # pre-check).
        with self.assertRaisesRegex(ComparisonError, "safer"):
            check_no_security_equivalence(
                [{"runtime": "A", "note": "Unikraft is safer and starts faster"}]
            )
        # The flexible-width "inherits the ... security" claim too.
        with self.assertRaisesRegex(ComparisonError, "inherits"):
            check_no_security_equivalence(
                [{"runtime": "X", "note": "inherits the Firecracker security model"}]
            )

    def test_boundary_profiles_are_not_security_claims(self):
        # The honest profiles (no equivalence wording) pass.
        report = comparison_report()
        check_no_security_equivalence(report["backends"])


def main():
    result = unittest.main(argv=[sys.argv[0]], exit=False, verbosity=1).result
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(
        json.dumps(
            {
                "comparison": comparison_report(),
                "status": "SELF-CHECKED" if result.wasSuccessful() else "FAILED",
            },
            indent=2,
        )
    )
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
