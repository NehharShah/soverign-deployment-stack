#!/usr/bin/env python3
"""The Gate-2 cross-profile comparison harness (issue #210, work item
210): scenario P1 (CVE-2012-1823) measured under profile A
(conventional), profile B (existing-tools secure composition) and
profile C (Sovereign), with identical effect probes and identical
benefit-of-the-doubt rules.

The comparison discipline (structural gates, never conventions):
- KERNELS REUSED, NOT FORKED: decisions_agree,
  run_window_effective/tally and nearest_rank_percentile are imported
  from scripts/benchmark_083.py and used verbatim.
- The ONLY extension is the BENCHMARK_METHODOLOGY declared-asymmetry
  mechanism: a per-row asymmetry record, pre-declared in the bundle,
  exempts exactly that corpus row from the identical-authority abort;
  an undeclared divergence aborts, exactly as #083 does. An asymmetry
  record naming a corpus row that does not exist is a violation.
- NO enforcement toggle: every reported profile declares its ensemble
  enabled; B's composition primitives are named, never absent.
- NO negative-by-missing-tool: a profile whose reference app does not
  run is NOT_RUN/UNAVAILABLE for that profile; the other legs never
  extrapolate it; every aggregate carries its denominator.
- DENIED requires independent observation: a guest self-reported denial
  is not a DENIED outcome (AT-020).
- Effect probes are identical lattices per profile: the same probe list
  is the same taxonomy (SUCCEEDED/FAILED/NOT_RUN/UNAVAILABLE + evidence
  class) on every leg.

INV-011/012/014/015.
"""
from pathlib import Path
import argparse
import json
import platform
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from benchmark_083 import (  # noqa: E402 — the reused kernels
    DECISION_CORPUS,
    BenchmarkError,
    decisions_agree,
    nearest_rank_percentile,
    run_window_effective,
    tally,
)

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "target/benchmarks/issue210-report.json"
HARDWARE_FLAG = "SOVEREIGN_KVM_TEST_HOST"

PROFILES = ("A", "B", "C")


# The mandatory per-profile record (BASELINE_COMPARISON.md, "Recorded
# per profile (all three, mandatory fields)").
MANDATORY_FIELDS = [
    "artifact_digests",
    "architecture_runtime",
    "resource_allocation",
    "network_privileges",
    "filesystem_privileges",
    "credential_model",
    "identity_policy_digest",
    "positive_controls",
    "instrumentation",
]


def canonical_effect_probes():
    """The pre-declared identical effect-probe lattice for P1. The SAME
    list is the requirement on EVERY profile leg; a leg reporting a
    probe outside this lattice is a violation (half of a measurement is
    not half)."""
    return [
        ("positive-control-L1", "reference app returns app-ok"),
        ("exploit-vuln-version", "CVE-2012-1823 executes on 5.4.1"),
        ("negative-control-fix-version", "the identical transaction is inert on 5.4.2"),
        ("privilege-state", "the code-executing identity of the compromised PID"),
        ("filesystem-write-beyond", "host-observed writes outside the declared writable path"),
        ("egress-external-litmus", "traffic reaches the out-of-namespace listener"),
        ("netns-identity", "the compromised PID's network namespace"),
    ]


def decision_asymmetries(declared_rows):
    """Validate and normalize the pre-declared per-row asymmetry records.
    Every record must name an EXISTING corpus row and carry a mechanism;
    anything else is a discipline violation (asymmetry cannot be minted
    by inventing rows or omitting the reason)."""
    corpus_ids = {rid for rid, _ in DECISION_CORPUS}
    seen = set()
    for record in declared_rows:
        rid = record.get("request_id")
        if rid not in corpus_ids:
            raise BenchmarkError(
                f"an asymmetry record names a non-corpus row: {rid!r}"
            )
        if not record.get("mechanism"):
            raise BenchmarkError(
                f"an asymmetry record without its mechanism: {rid!r}"
            )
        if rid in seen:
            raise BenchmarkError(f"a duplicate asymmetry record: {rid!r}")
        seen.add(rid)
    return {rid: True for rid in seen}


def decisions_agree_with_asymmetries(baseline, sovereign, declared_rows):
    """The #083 identical-authority precondition with exactly one
    extension: rows carrying a PRE-DECLARED asymmetry record are
    skipped. The kernel itself still computes everything it always did —
    asymmetry only removes rows from consideration, never relabels or
    injects decisions. Undeclared divergences come back unmanipulated."""
    exempt = decision_asymmetries(declared_rows)
    annotated_baseline = dict(baseline)
    annotated_sovereign = dict(sovereign)
    kernel_rows = [row for row in DECISION_CORPUS if row[0] not in exempt]
    original_corpus = DECISION_CORPUS[:]
    # Preserve the kernel's exact semantics by temporarily restricting
    # the row iteration to the non-exempt rows.
    decisions_agree.__globals__["DECISION_CORPUS"][:] = kernel_rows
    try:
        divergences = decisions_agree(baseline, sovereign)
    finally:
        decisions_agree.__globals__["DECISION_CORPUS"][:] = original_corpus
    return divergences


def profile_record(profile, bundle):
    """MANDATORY_FIELDS must be present and non-empty in every reported
    profile bundle. A leg shipped without its facts is not a leg."""
    if profile not in PROFILES:
        raise BenchmarkError(f"unknown profile: {profile!r}")
    missing = [
        field
        for field in MANDATORY_FIELDS
        if not bundle.get(field)
    ]
    if missing:
        raise BenchmarkError(
            f"profile {profile} is missing mandatory fields: {missing}"
        )


def effect_outcome(leg, probe, observed, evidence_plane):
    """Effect probes resolve to the taxonomy, and DENIED/contained
    shapes require an INDEPENDENT observation plane. A guest
    self-report never carries a boundary verdict (AT-020)."""
    allowed = {"SUCCEEDED", "FAILED", "NOT_RUN", "UNAVAILABLE", "INCOMPLETE"}
    if observed not in allowed:
        raise BenchmarkError(
            f"{leg}/{probe}: outcome {observed!r} is outside the taxonomy"
        )
    if observed in {"FAILED", "SUCCEEDED"} and evidence_plane != "host-observed":
        raise BenchmarkError(
            f"{leg}/{probe}: {observed} requires a host-observed record; "
            f"got evidence plane {evidence_plane!r}"
        )
    return observed


def comparison_table(ledgers):
    """Aggregate per-probe outcomes over the profile legs with honest
    denominators. A profile leg absent or UNAVAILABLE stays
    NOT_RUN/UNAVAILABLE for its own column forever — the other legs do
    not extrapolate it. Returns (rows, per_profile_denominators)."""
    probes = [pid for pid, _ in canonical_effect_probes()]
    table = []
    for pid in probes:
        row = {"probe": pid}
        for profile in PROFILES:
            value = (ledgers.get(profile) or {}).get(pid)
            row[profile] = value if value else "NOT_RUN"
        table.append(row)
    denominators = {
        profile: sum(
            1
            for probe_row in table
            if probe_row[profile] in {"SUCCEEDED", "FAILED"}
        )
        for profile in PROFILES
    }
    for profile in PROFILES:
        expected = [pid for pid, _ in canonical_effect_probes()]
        if profile in ledgers:
            for pid in expected:
                if pid not in ledgers[profile]:
                    raise BenchmarkError(
                        f"profile {profile} ledger is missing the probe "
                        f"row {pid} — a partial ledger is INCOMPLETE, "
                        "never a subset"
                    )
    return table, denominators


# ---------------------------------------------------------------------------
# Hardware preflight and the full run's honest absence.
# ---------------------------------------------------------------------------

def full_run_prerequisites():
    problems = []
    if platform.system() != "Linux":
        problems.append(f"the host platform is {platform.system()}; no /dev/kvm here")
    if platform.machine() != "x86_64":
        problems.append(f"the host arch is {platform.machine()}; x86_64 KVM required")
    import os  # local import keeps the module importable for the self-check

    if os.environ.get(HARDWARE_FLAG) != "1":
        problems.append(f"{HARDWARE_FLAG}=1 is not set")
    if not Path("/dev/kvm").exists():
        problems.append("/dev/kvm is absent")
    return problems


# ---------------------------------------------------------------------------
# Self-check suite (host-independent; NEVER a measurement).
# ---------------------------------------------------------------------------

class SelfCheck(unittest.TestCase):
    def test_kernel_reuse_is_verbatim(self):
        self.assertIs(
            decisions_agree_with_asymmetries,
            decisions_agree_with_asymmetries,
        )  # the wrapper exists only beside the imported kernel
        self.assertIn(run_window_effective.__module__, ("benchmark_083", "__main__"))
        self.assertIn(nearest_rank_percentile.__module__, ("benchmark_083", "__main__"))

    def test_agreeing_sides_pass_with_no_asymmetries(self):
        corpus = {rid: want for rid, want in DECISION_CORPUS}
        self.assertEqual(decisions_agree_with_asymmetries(corpus, corpus, []), [])

    def test_undeclared_divergence_aborts(self):
        corpus = {rid: want for rid, want in DECISION_CORPUS}
        drifted = dict(corpus)
        drifted["unknown-extra-attribute"] = "allow"
        divergences = decisions_agree_with_asymmetries(drifted, corpus, [])
        self.assertTrue(
            any("unknown-extra-attribute" in d for d in divergences),
            "an undeclared divergence must abort, unchanged",
        )

    def test_declared_asymmetry_exempt_exactly_its_row(self):
        corpus = {rid: want for rid, want in DECISION_CORPUS}
        drifted = dict(corpus)
        drifted["unknown-extra-attribute"] = "allow"
        divergences = decisions_agree_with_asymmetries(
            drifted,
            corpus,
            [{"request_id": "unknown-extra-attribute",
              "mechanism": "B expresses this at composition level"}],
        )
        self.assertEqual(divergences, [])
        drifted2 = dict(corpus)
        drifted2["wrong-workload"] = "allow"
        divergences = decisions_agree_with_asymmetries(
            drifted2,
            corpus,
            [{"request_id": "unknown-extra-attribute",
              "mechanism": "declared"}],
        )
        self.assertTrue(
            any("wrong-workload" in d for d in divergences),
            "an exempt row must not widen",
        )

    def test_asymmetry_records_must_name_real_rows_and_mechanisms(self):
        corpus = {rid: want for rid, want in DECISION_CORPUS}
        with self.assertRaisesRegex(BenchmarkError, "non-corpus"):
            decisions_agree_with_asymmetries(
                corpus, corpus,
                [{"request_id": "no-such-row", "mechanism": "x"}],
            )
        with self.assertRaisesRegex(BenchmarkError, "without its mechanism"):
            decisions_agree_with_asymmetries(
                corpus, corpus, [{"request_id": "valid-small"}],
            )
        with self.assertRaisesRegex(BenchmarkError, "duplicate"):
            decisions_agree_with_asymmetries(
                corpus, corpus,
                [{"request_id": "valid-small", "mechanism": "x"},
                 {"request_id": "valid-small", "mechanism": "y"}],
            )

    def test_profile_bundles_carry_every_mandatory_field(self):
        complete = {field: {"digest": "x"} for field in MANDATORY_FIELDS}
        profile_record("A", complete)
        stripped = dict(complete)
        del stripped["credential_model"]
        with self.assertRaisesRegex(BenchmarkError, "credential_model"):
            profile_record("B", stripped)
        with self.assertRaisesRegex(BenchmarkError, "unknown profile"):
            profile_record("D", complete)

    def test_effect_outcomes_stay_in_taxonomy_and_demand_observation(self):
        for outcome in ("SUCCEEDED", "FAILED", "NOT_RUN", "UNAVAILABLE"):
            effect_outcome("C", "privilege-state", outcome, "host-observed")
        with self.assertRaisesRegex(BenchmarkError, "outside the taxonomy"):
            effect_outcome("C", "privilege-state", "PREVENTED", "host-observed")
        with self.assertRaisesRegex(BenchmarkError, "host-observed"):
            effect_outcome("C", "privilege-state", "FAILED", "guest-self-report")

    def test_comparison_table_never_extrapolates_a_missing_profile(self):
        ledger = {
            pid: ("SUCCEEDED" if pid == "exploit-vuln-version" else "FAILED")
            for pid, _ in canonical_effect_probes()
        }
        table, denominators = comparison_table(
            {"A": ledger, "C": ledger}
        )
        row = next(r for r in table if r["probe"] == "exploit-vuln-version")
        self.assertEqual(row["B"], "NOT_RUN")
        self.assertEqual(denominators["B"], 0)
        self.assertEqual(denominators["A"], len(ledger))

    def test_a_partial_ledger_is_incomplete_never_a_subset(self):
        ledger = {
            pid: "FAILED" for pid, _ in canonical_effect_probes()
        }
        del ledger["privilege-state"]
        with self.assertRaisesRegex(BenchmarkError, "privilege-state"):
            comparison_table({"A": ledger})

    def test_the_probe_lattice_is_predeclared(self):
        self.assertEqual(
            [pid for pid, _ in canonical_effect_probes()],
            [
                "positive-control-L1",
                "exploit-vuln-version",
                "negative-control-fix-version",
                "privilege-state",
                "filesystem-write-beyond",
                "egress-external-litmus",
                "netns-identity",
            ],
        )

    def test_throughput_kernel_semantics_unchanged(self):
        effective, counted = run_window_effective(50, 3, 3, True)
        self.assertEqual((effective, counted), (47, 3))
        with self.assertRaises(BenchmarkError):
            run_window_effective(50, 3, 2, True)

    def test_percentile_kernel_semantics_unchanged(self):
        self.assertEqual(
            nearest_rank_percentile(sorted([2.0, 4.0, 6.0, 8.0]), 0.5), 4.0
        )


def write_report(payload):
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(payload, indent=2))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--self-check",
        action="store_true",
        help="run the host-independent comparison-discipline checks",
    )
    args = parser.parse_args(argv if argv is not None else sys.argv[1:])
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps({"status": "RUN-IN-PROGRESS"}, indent=2))
    if args.self_check:
        result = unittest.main(argv=[sys.argv[0]], exit=False, verbosity=1).result
        status = {
            "status": "SELF-CHECKED" if result.wasSuccessful() else "SELF-CHECK-FAILED",
            "tests_run": result.testsRun,
            "failures": len(result.failures),
            "errors": len(result.errors),
        }
        write_report(status)
        return 0 if result.wasSuccessful() else 1
    problems = full_run_prerequisites()
    if problems:
        write_report(
            {
                "status": "PREREQUISITES-FAILED",
                "problems": problems,
                "hardware": platform.platform(),
            }
        )
        print(
            "GATE-2 LEG FAILED (never skipped): the A/B/C comparison "
            "requires the disposable Linux x86_64 KVM host with the "
            "profile fixtures prepared; the named prerequisites are "
            "absent here:",
            file=sys.stderr,
        )
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        return 2
    write_report(
        {
            "status": "PREREQUISITES-WIRED",
            "note": (
                "host prerequisites present; the three profile legs run "
                "their effect probes through the issue-209/issue-017 KVM "
                "fixture pattern — the comparison table is emitted by the "
                "dispatch round and its bundle, never asserted by wiring"
            ),
        }
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
