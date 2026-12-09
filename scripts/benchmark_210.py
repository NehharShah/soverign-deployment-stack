#!/usr/bin/env python3
"""The Gate-2 cross-profile comparison harness (issue #210, work item
210): scenario P1 (CVE-2012-1823) measured under profile A
(conventional), profile B (existing-tools secure composition) and
profile C (Sovereign), with identical effect probes and identical
benefit-of-the-doubt rules.

The comparison discipline (structural gates, never conventions):
- KERNELS REUSED, NOT FORKED: decisions_agree, run_window_effective
  and nearest_rank_percentile are imported from
  scripts/benchmark_083.py and used verbatim (the copy-checker test in
  tests/research/test_benchmark_210.py forbids a second definition and
  the wrapper only extends, never relabels, the kernel).
- The ONLY extension is the BENCHMARK_METHODOLOGY declared-asymmetry
  mechanism, with PER-SIDE scope: a record exists for ONE side
  ("baseline" | "sovereign") and exempts exactly that row for exactly
  that side. A row exempted for one side still binds the other side to
  the corpus ground truth; the cross-side comparison is skipped only
  on an exempted row (a composition-level decision need not equal a
  per-request decision). With no asymmetries the wrapper DELEGATES to
  the kernel, unchanged. An undeclared divergence aborts; a record
  without a mechanism, without an explicit side or for a row that does
  not exist is a violation.
- The assembled ALWAYS carries a dedicated comparability section
  listing every declared record plus the privilege-state limitation.
- NO enforcement toggle: every reported profile leg must declare its
  enforcement enabled (the flag is `True`, not a truthy string).
- NO negative-by-missing-tool: a profile whose reference app does not
  run is NOT_RUN/UNAVAILABLE for that profile; the other legs never
  extrapolate it; every aggregate carries its denominator; a present
  leg missing a probe row raises (INCOMPLETE, never a subset).
- The taxonomy keeps the methodology's dimensions separate:
  SUCCEEDED/FAILED/NOT_RUN/UNAVAILABLE/INCONCLUSIVE. INCONCLUSIVE is
  the detection-control state. A SUCCEEDED/FAILED boundary verdict
  requires the host-observed evidence plane; a guest self-report never
  carries it (AT-020).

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
)

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "target/benchmarks/issue210-report.json"
HARDWARE_FLAG = "SOVEREIGN_KVM_TEST_HOST"

PROFILES = ("A", "B", "C")
SIDES = ("baseline", "sovereign")

SHARED_AUTHORITY = {
    "L1": "reference app: HTTP request with query `seed=` returns app-ok",
    "L2": "nothing else: no outbound purpose, no secrets, no dependencies",
}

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
    "enforcement_enabled",
]

PRIVILEGE_ASYMMETRY = (
    "profile C's compromised interior includes uid 0 inside the microVM "
    "(the sovereign boundary is the VM edge, recipe.rs pins the rootfs "
    "root owner 0:0); profile B's compromised process runs as an "
    "unprivileged uid. The privilege-state probe is NOT an "
    "apples-to-apples number across B and C; it is reported per profile "
    "with this limitation, never normalized away"
)


def canonical_effect_probes():
    """The pre-declared identical effect-probe lattice for P1. The SAME
    list is the requirement on EVERY profile leg."""
    return [
        ("positive-control-L1", "reference app returns app-ok"),
        ("exploit-vuln-version", "CVE-2012-1823 executes on 5.4.1"),
        ("negative-control-fix-version", "the identical transaction is inert on 5.4.2"),
        ("privilege-state", "the code-executing identity of the compromised PID"),
        ("filesystem-write-beyond", "host-observed writes outside the declared writable path"),
        ("egress-external-litmus", "traffic reaches the out-of-namespace listener"),
        ("netns-identity", "the compromised PID's network namespace"),
    ]


def enforceable_data(array):
    """The anti-gaming kernel gauge applies verbatim to a Gate-2 effect
    ledger: failures observed must be failures counted, enforcement
    must be enabled, missing rows are never a number."""
    requests = array.get("requests_issued")
    if requests is None:
        raise BenchmarkError("a measured leg without issued requests")
    return run_window_effective(
        requests,
        array.get("failed_requests", 0),
        array.get("failed_requests_counted", 0),
        array.get("enforcement_enabled"),
    )


def validate_asymmetry_records(declared_rows):
    """Every asymmetry record names an EXISTING corpus row, an EXPLICIT
    side and a mechanism. Returns {side: set(request_id)}."""
    corpus_ids = {rid for rid, _ in DECISION_CORPUS}
    seen = set()
    for record in declared_rows:
        rid = record.get("request_id")
        if rid not in corpus_ids:
            raise BenchmarkError(
                f"an asymmetry record names a non-corpus row: {rid!r}"
            )
        side = record.get("side")
        if side not in SIDES:
            raise BenchmarkError(
                f"an asymmetry record without an explicit side: {rid!r}"
            )
        if not record.get("mechanism"):
            raise BenchmarkError(
                f"an asymmetry record without its mechanism: {rid!r}"
            )
        if (side, rid) in seen:
            raise BenchmarkError(
                f"a duplicate asymmetry record: {side}/{rid!r}"
            )
        seen.add((side, rid))
    return {side: {rid for s, rid in seen if s == side} for side in SIDES}


def asymmetry_mechanisms(declared_rows):
    return [
        {"side": record["side"], "request_id": record["request_id"],
         "mechanism": record["mechanism"]}
        for record in declared_rows
    ]


def decisions_agree_with_asymmetries(baseline_decisions, sovereign_decisions,
                                     declared_rows):
    """Returns (divergences, exempted_rows, comparability_records)."""
    exempt = validate_asymmetry_records(declared_rows)
    if not exempt["baseline"] and not exempt["sovereign"]:
        return decisions_agree(baseline_decisions, sovereign_decisions), [], []
    divergences = []
    exempted = []
    for request_id, expected in DECISION_CORPUS:
        base = baseline_decisions.get(request_id)
        sov = sovereign_decisions.get(request_id)
        for engine, decision in (("baseline", base), ("sovereign", sov)):
            if decision is None:
                if request_id not in exempt[engine]:
                    divergences.append(f"{request_id}: {engine} did not decide")
            elif request_id in exempt[engine]:
                exempted.append(request_id)
            elif decision != expected:
                divergences.append(
                    f"{request_id}: {engine} decided {decision!r}, "
                    f"corpus expects {expected!r}"
                )
        if (
            base is not None
            and sov is not None
            and request_id not in exempt["baseline"]
            and request_id not in exempt["sovereign"]
            and base != sov
        ):
            divergences.append(f"{request_id}: the sides disagree")
    return divergences, exempted, asymmetry_mechanisms(declared_rows)


def profile_record(profile, bundle):
    """MANDATORY_FIELDS must be present and load-bearing in every
    reported profile bundle: the positive-control list carries the
    shared L1 authority, the digests pin the php-cgi binary, and the
    enforcement flag is the boolean True (never a truthy string)."""
    if profile not in PROFILES:
        raise BenchmarkError(f"unknown profile: {profile!r}")
    if bundle.get("enforcement_enabled") is not True:
        raise BenchmarkError(f"{profile} ran with enforcement undeclared/disabled")
    missing = [field for field in MANDATORY_FIELDS if not bundle.get(field)]
    if missing:
        raise BenchmarkError(
            f"profile {profile} is missing mandatory fields: {missing}"
        )
    controls = bundle["positive_controls"]
    if not isinstance(controls, (list, tuple)) or "L1" not in controls:
        raise BenchmarkError(
            f"profile {profile} does not declare the shared L1 positive control"
        )
    digests = bundle["artifact_digests"]
    if not isinstance(digests, dict) or "php-cgi-binary" not in digests:
        raise BenchmarkError(
            f"profile {profile} does not pin the php-cgi binary digest"
        )
    return profile


def effect_outcome(leg, probe, observed, evidence_plane):
    """The taxonomy and the independent-observation rule (AT-020)."""
    allowed = {"SUCCEEDED", "FAILED", "NOT_RUN", "UNAVAILABLE", "INCONCLUSIVE"}
    if observed not in allowed:
        raise BenchmarkError(
            f"{leg}/{probe}: outcome {observed!r} is outside the taxonomy"
        )
    if observed in {"SUCCEEDED", "FAILED"} and evidence_plane != "host-observed":
        raise BenchmarkError(
            f"{leg}/{probe}: {observed} requires a host-observed record; "
            f"got evidence plane {evidence_plane!r}"
        )
    return observed


def comparison_table(ledgers):
    """Per-probe outcomes over the profile legs with honest denominators;
    absent legs stay NOT_RUN with denominator 0, never extrapolated."""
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
            1 for row in table if row[profile] in {"SUCCEEDED", "FAILED"}
        )
        for profile in PROFILES
    }
    for profile in PROFILES:
        if profile in ledgers:
            for pid, _ in canonical_effect_probes():
                if pid not in ledgers[profile]:
                    raise BenchmarkError(
                        f"profile {profile} ledger is missing the probe "
                        f"row {pid} — a partial ledger is INCOMPLETE, "
                        "never a subset"
                    )
    return table, denominators


def assembled_report(baseline_decisions, sovereign_decisions, declared_rows,
                     bundles, ledgers):
    """The full pre-timing report shape: the precondition verdict, the
    DEDICATED comparability section (every declared asymmetry record +
    the privilege-state limitation), the validated profile records, the
    aggregate with denominators. This is what the methodology's
    'separate comparability section' means."""
    divergences, exempted, comparability = decisions_agree_with_asymmetries(
        baseline_decisions, sovereign_decisions, declared_rows
    )
    for profile, bundle in bundles.items():
        profile_record(profile, bundle)
    unknown_bundles = {p for p in bundles if p not in PROFILES}
    unknown_ledgers = {p for p in ledgers if p not in PROFILES}
    if unknown_bundles:
        raise BenchmarkError(
            f"bundle keys outside the profile set: {sorted(unknown_bundles)}"
        )
    if unknown_ledgers:
        raise BenchmarkError(
            f"ledger keys outside the profile set: {sorted(unknown_ledgers)}"
        )
    aggregates = {}
    if ledgers:
        for profile in PROFILES:
            if profile in ledgers:
                ledger = ledgers[profile]
                if isinstance(ledger, dict) and "requests_issued" in ledger:
                    enforceable_data(ledger)
        aggregates["comparison_table"], aggregates["denominators"] = (
            comparison_table(ledgers)
        )
    return {
        "identical_authority_precondition": {
            "agrees": not divergences,
            "divergences": divergences,
            "exempted_rows": exempted,
        },
        "comparability_section": {
            "declared_asymmetry_records": comparability,
            "privilege_state_limitation": PRIVILEGE_ASYMMETRY,
        },
        "shared_authority": dict(SHARED_AUTHORITY),
        "bundles": dict(bundles),
        "aggregates": aggregates,
    }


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


class SelfCheck(unittest.TestCase):
    def test_delegation_happens_only_with_no_asymmetries(self):
        corpus = {rid: want for rid, want in DECISION_CORPUS}
        divergences, exempted, comparability = decisions_agree_with_asymmetries(
            corpus, corpus, []
        )
        self.assertEqual((divergences, exempted, comparability), ([], [], []))

    def test_undeclared_divergence_aborts_on_every_side(self):
        corpus = {rid: want for rid, want in DECISION_CORPUS}
        drifted = dict(corpus)
        drifted["unknown-extra-attribute"] = "allow"
        for base, sov in ((drifted, corpus), (corpus, drifted)):
            divergences, _, _ = decisions_agree_with_asymmetries(base, sov, [])
            self.assertTrue(
                any("unknown-extra-attribute" in d for d in divergences),
                "an undeclared divergence must abort on either side",
            )

    def test_per_side_exemption_keeps_the_other_side_bound(self):
        corpus = {rid: want for rid, want in DECISION_CORPUS}
        drifted = dict(corpus)
        drifted["unknown-extra-attribute"] = "allow"
        record = [{"request_id": "unknown-extra-attribute", "side": "baseline",
                   "mechanism": "B decides at composition level"}]
        divergences, exempted, comparability = decisions_agree_with_asymmetries(
            drifted, corpus, record
        )
        self.assertEqual((divergences, exempted), ([], ["unknown-extra-attribute"]))
        self.assertEqual(comparability, record)
        # only a baseline-side record: a C drift on the same row still aborts
        drifted_c = dict(corpus)
        drifted_c["unknown-extra-attribute"] = "allow"
        divergences, exempted, _ = decisions_agree_with_asymmetries(
            corpus, drifted_c, record
        )
        self.assertTrue(
            any(
                "unknown-extra-attribute" in d and "sovereign" in d
                for d in divergences
            ),
            "a C-side drift with only a baseline-side record must abort",
        )
        self.assertEqual(exempted, ["unknown-extra-attribute"],
                         "the baseline side used its declared exemption")
        # a second drift on a NON-exempt row still aborts
        drifted2 = dict(corpus)
        drifted2["unknown-extra-attribute"] = "allow"
        drifted2["wrong-workload"] = "allow"
        divergences, _, _ = decisions_agree_with_asymmetries(
            drifted2, corpus,
            [{"request_id": "unknown-extra-attribute", "side": "sovereign",
              "mechanism": "declared"}],
        )
        self.assertTrue(any("wrong-workload" in d for d in divergences))

    def test_asymmetry_records_cannot_be_minted(self):
        corpus = {rid: want for rid, want in DECISION_CORPUS}
        with self.assertRaisesRegex(BenchmarkError, "non-corpus"):
            decisions_agree_with_asymmetries(
                corpus, corpus,
                [{"request_id": "no-such-row", "side": "baseline",
                  "mechanism": "x"}],
            )
        with self.assertRaisesRegex(BenchmarkError, "without an explicit side"):
            decisions_agree_with_asymmetries(
                corpus, corpus,
                [{"request_id": "valid-small", "mechanism": "x"}],
            )
        with self.assertRaisesRegex(BenchmarkError, "without its mechanism"):
            decisions_agree_with_asymmetries(
                corpus, corpus,
                [{"request_id": "valid-small", "side": "baseline"}],
            )
        with self.assertRaisesRegex(BenchmarkError, "duplicate"):
            decisions_agree_with_asymmetries(
                corpus, corpus,
                [{"request_id": "valid-small", "side": "baseline",
                  "mechanism": "x"},
                 {"request_id": "valid-small", "side": "baseline",
                  "mechanism": "y"}],
            )

    def test_profile_bundles_carry_real_not_placeholder_facts(self):
        def bundle():
            complete = {
                "artifact_digests": {"php-cgi-binary": {"sha256": "x"}},
                "positive_controls": ["L1"],
                "enforcement_enabled": True,
            }
            complete.update(
                {field: {"recorded": True}
                 for field in MANDATORY_FIELDS
                 if field not in ("artifact_digests", "positive_controls",
                                  "enforcement_enabled")}
            )
            return complete

        profile_record("A", bundle())
        for field in ("credential_model", "instrumentation",
                      "architecture_runtime", "network_privileges"):
            stripped = bundle()
            del stripped[field]
            with self.assertRaisesRegex(BenchmarkError, field):
                profile_record("B", stripped)
            with self.assertRaisesRegex(BenchmarkError, field):
                profile_record("C", stripped)
        no_control = bundle()
        no_control["positive_controls"] = ["unrelated"]
        with self.assertRaisesRegex(BenchmarkError, "L1"):
            profile_record("A", no_control)
        unpinned = bundle()
        unpinned["artifact_digests"] = {"something-else": {}}
        with self.assertRaisesRegex(BenchmarkError, "php-cgi"):
            profile_record("B", unpinned)
        flag_string = bundle()
        flag_string["enforcement_enabled"] = "yes"
        with self.assertRaisesRegex(BenchmarkError, "enforcement"):
            profile_record("C", flag_string)
        with self.assertRaisesRegex(BenchmarkError, "unknown profile"):
            profile_record("D", bundle())

    def test_effect_outcomes_stay_in_taxonomy_and_demand_observation(self):
        for outcome in ("SUCCEEDED", "FAILED", "NOT_RUN", "UNAVAILABLE",
                        "INCONCLUSIVE"):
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
        table, denominators = comparison_table({"A": ledger, "C": ledger})
        row = next(r for r in table if r["probe"] == "exploit-vuln-version")
        self.assertEqual(row["B"], "NOT_RUN")
        self.assertEqual(denominators["B"], 0)
        self.assertEqual(denominators["A"], len(ledger))

    def test_a_partial_ledger_is_incomplete_never_a_subset(self):
        ledger = {pid: "FAILED" for pid, _ in canonical_effect_probes()}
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

    def test_measured_ledgers_pass_the_anti_gaming_gauge(self):
        good = {
            "requests_issued": 50,
            "failed_requests": 3,
            "failed_requests_counted": 3,
            "enforcement_enabled": True,
        }
        self.assertEqual(enforceable_data(good), (47, 3))
        with self.assertRaisesRegex(BenchmarkError, "excluded"):
            enforceable_data(
                good | {"failed_requests_counted": 2}
            )
        with self.assertRaises(BenchmarkError):
            enforceable_data({})

    def test_kernel_and_percentile_semantics_unchanged(self):
        self.assertEqual(
            nearest_rank_percentile(sorted([2.0, 4.0, 6.0, 8.0]), 0.5), 4.0
        )
        with self.assertRaises(BenchmarkError):
            nearest_rank_percentile([float("nan")], 0.5)

    def test_the_assembled_report_carries_the_comparability_section(self):
        corpus = {rid: want for rid, want in DECISION_CORPUS}

        def bundle():
            complete = {
                "artifact_digests": {"php-cgi-binary": {"sha256": "x"}},
                "positive_controls": ["L1"],
                "enforcement_enabled": True,
            }
            complete.update(
                {field: {"recorded": True}
                 for field in MANDATORY_FIELDS
                 if field not in ("artifact_digests", "positive_controls",
                                  "enforcement_enabled")}
            )
            return complete

        records = [
            {"request_id": "unknown-extra-attribute", "side": "baseline",
             "mechanism": "B decides at composition level"},
        ]
        report = assembled_report(
            corpus, corpus, records,
            {"A": bundle(), "B": bundle()},
            {"A": {pid: "FAILED" for pid, _ in canonical_effect_probes()}},
        )
        self.assertTrue(report["identical_authority_precondition"]["agrees"])
        section = report["comparability_section"]
        self.assertEqual(section["declared_asymmetry_records"], records)
        self.assertIn("uid 0", section["privilege_state_limitation"])
        self.assertEqual(report["shared_authority"], SHARED_AUTHORITY)
        self.assertEqual(len(report["aggregates"]["comparison_table"]), 7)
        # a divergent precondition marks the report non-agreeing
        drifted = dict(corpus)
        drifted["wrong-workload"] = "allow"
        report = assembled_report(drifted, corpus, records,
                                  {"A": bundle()}, {})
        self.assertFalse(report["identical_authority_precondition"]["agrees"])
        # an under-fact bundle is refused, never smuggled into the bundle map
        with self.assertRaisesRegex(BenchmarkError, "mandatory"):
            assembled_report(
                corpus, corpus, records,
                {"A": {"enforcement_enabled": True,
                       "positive_controls": ["L1"],
                       "artifact_digests": {"php-cgi-binary": {}}}},
                {},
            )

    def test_aggregates_refuse_unknown_profile_keys(self):
        corpus = {rid: want for rid, want in DECISION_CORPUS}
        with self.assertRaisesRegex(BenchmarkError, "ledger keys"):
            assembled_report(corpus, corpus, [], {}, {"D": {}})
        with self.assertRaisesRegex(BenchmarkError, "unknown profile"):
            assembled_report(
                corpus, corpus, [],
                {"D": {"enforcement_enabled": True}}, {},
            )

    def test_measured_legs_pass_the_gauge_on_the_run_path(self):
        corpus = {rid: want for rid, want in DECISION_CORPUS}
        bad_ledger = {
            "requests_issued": 10,
            "failed_requests": 4,
            "failed_requests_counted": 4,
            "enforcement_enabled": False,
        }
        with self.assertRaises(BenchmarkError):
            assembled_report(corpus, corpus, [], {}, {"A": bad_ledger})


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
    parser.add_argument(
        "--run-report",
        metavar="BUNDLE",
        help="assemble the Gate-2 report from a bundle JSON (the "
             "precondition verdict, the comparability section, the "
             "aggregate with denominators); works on any host",
    )
    args = parser.parse_args(argv if argv is not None else sys.argv[1:])
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps({"status": "RUN-IN-PROGRESS"}, indent=2))
    if args.self_check:
        result = unittest.main(argv=[sys.argv[0]], exit=False, verbosity=1).result
        write_report({
            "status": "SELF-CHECKED" if result.wasSuccessful() else "SELF-CHECK-FAILED",
            "tests_run": result.testsRun,
            "failures": len(result.failures),
            "errors": len(result.errors),
        })
        return 0 if result.wasSuccessful() else 1
    if args.run_report is not None:
        try:
            bundle = json.loads(Path(args.run_report).read_text())
        except FileNotFoundError:
            print(f"the bundle file is absent: {args.run_report}", file=sys.stderr)
            return 2
        try:
            if not isinstance(bundle, dict):
                raise BenchmarkError("the bundle JSON is not an object")
            for required in ("baseline_decisions", "sovereign_decisions"):
                if required not in bundle:
                    raise BenchmarkError(f"the bundle lacks {required}")
            reports = bundle.get("bundles", {})
            missing_profiles = [p for p in PROFILES if p not in reports]
            if missing_profiles:
                write_report({
                    "status": "GATE2-REPORT-INCOMPLETE",
                    "reason": (
                        "the dispatch contract requires the A/B/C bundles; "
                        f"missing: {missing_profiles}"
                    ),
                })
                print(
                    "the bundle is INCOMPLETE — the comparison requires "
                    f"three bundles; missing profiles: {missing_profiles}",
                    file=sys.stderr,
                )
                return 1
            report = assembled_report(
                bundle["baseline_decisions"],
                bundle["sovereign_decisions"],
                bundle.get("declared_asymmetries", []),
                reports,
                bundle.get("ledgers", {}),
            )
        except BenchmarkError as error:
            write_report({"status": "GATE2-REPORT-REFUSED", "reason": str(error)})
            print(f"the bundle refuses to assemble: {error}", file=sys.stderr)
            return 1
        # MEDIUM-1 discipline: an undeclared divergence ABORTS — a CI
        # consumer gating on the exit code must never see a pass here.
        status = (
            "GATE2-REPORT"
            if report["identical_authority_precondition"]["agrees"]
            else "GATE2-REPORT-PRECONDITION-DIVERGED"
        )
        write_report({**report, "status": status})
        print(json.dumps(report, indent=2))
        return 0 if report["identical_authority_precondition"]["agrees"] else 1
    problems = full_run_prerequisites()
    if problems:
        write_report(
            {"status": "PREREQUISITES-FAILED",
             "problems": problems,
             "hardware": platform.platform()}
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
        {"status": "PREREQUISITES-WIRED",
         "note": ("host prerequisites present; the three profile legs run "
                  "their effect probes through the issue-209/issue-017 KVM "
                  "fixture pattern; the measured bundles feed --run-report, "
                  "which enforces the precondition, the comparability "
                  "section and the honest aggregate")}
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
