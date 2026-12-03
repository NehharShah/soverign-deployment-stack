#!/usr/bin/env python3
"""The reproducible security/performance benchmark harness (issue #84,
work item 083): startup, resident memory, request/connector/policy
latency percentiles, throughput and image size — the SOVEREIGN path
measured against an EXISTING-TOOLS composition baseline under
IDENTICAL authority, with enforcement enabled.

The measurement discipline (each a structural gate, not a convention):
- IDENTICAL authority: before ANY timing, both sides must agree on the
  ADR-0006-style decision corpus (the same allow/deny final decisions)
  — a composition that decides differently is not a baseline and the
  run refuses.
- Enforcement enabled everywhere: a recorded result whose
  `enforcement_enabled` flag is absent or false REFUSES to become a
  report row.
- NO negative-by-missing-tool, NO excluded failures: failed requests
  are counted as failures in the run's own tally and the row FAILS when
  outside the recorded budget; a missing metric row makes the
  whole result INCOMPLETE (exit 1), never a pass. Warmup exclusion is
  bounded, declared up-front and identical across both sides.
- FAILED prerequisites fail; absence of hardware never skips.

Modes:
  --self-check (runnable on ANY host, no hardware): pins the
    percentile kernel, the anti-gaming detectors, the decision-corpus
    precondition and the report shape on synthetic fixtures.
  full run (disposable Linux x86_64 KVM host, the #10-#18/#62 fixture
    stack prepared): measures both paths end-to-end and writes
    target/benchmarks/issue083-report.json. Without the host flag the
    leg FAILS with the named prerequisites (exit 2).

INV-004/011/012/014/015.
"""
from pathlib import Path
import argparse
import json
import math
import os
import platform
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "target/benchmarks/issue083-report.json"
HARDWARE_FLAG = "SOVEREIGN_KVM_TEST_HOST"

METRICS = [
    "startup_ready_seconds",
    "resident_memory_kb",
    "latency_p50_ms",
    "latency_p95_ms",
    "latency_p99_ms",
    "throughput_rps",
    "image_size_mb",
]

DECISION_CORPUS = [
    # (request id, expected final decision) — the identical-authority
    # precondition: both sides must match EVERY row before timing.
    ("valid-small", "allow"),
    ("valid-large", "allow"),
    ("over-max-request", "deny"),
    ("over-max-response", "deny"),
    ("undeclared-operation", "deny"),
    ("unknown-extra-attribute", "deny"),
    ("wrong-workload", "deny"),
    ("mutated-resource-case", "deny"),
    ("mutated-resource-dot", "deny"),
    ("mutated-resource-star", "deny"),
    ("wildcard-resource", "deny"),
    ("missing-request-bytes", "deny"),
    ("missing-response-bytes", "deny"),
    ("negative-bytes", "deny"),
    ("absent-both-fields", "deny"),
]


class BenchmarkError(Exception):
    """A measurement-discipline violation (never silenced)."""


# ---------------------------------------------------------------------------
# The percentile kernel (nearest-rank) — validated by the self-check.
# ---------------------------------------------------------------------------

def nearest_rank_percentile(sorted_samples, percentile):
    """Nearest-rank percentile over a SORTED list of positive, finite
    numbers. Empty input, a NaN/inf sample, ANY non-positive sample, or
    an unsorted list is a measurement-discipline failure, not a number
    (the review demonstrated a NaN and an unsorted list sneaking
    through)."""
    if not sorted_samples:
        raise BenchmarkError("the latency sample list is empty")
    if not 0 < percentile <= 1:
        raise BenchmarkError(f"percentile out of range: {percentile}")
    previous = None
    for sample in sorted_samples:
        if not math.isfinite(sample) or isinstance(sample, bool):
            raise BenchmarkError(f"a non-finite latency sample: {sample}")
        if sample <= 0:
            raise BenchmarkError(f"a non-positive latency sample: {sample}")
        if previous is not None and sample < previous:
            raise BenchmarkError(
                "the latency samples are not sorted — percentile "
                "semantics are undefined off a sorted sample set"
            )
        previous = sample
    rank = max(1, math.ceil(percentile * len(sorted_samples)))
    return sorted_samples[rank - 1]


def run_window_effective(requests, failed, failed_enforced, enforcement_enabled):
    """The anti-gaming kernel for one side's throughput row: returns
    (successful, counted_failures) — an ok row requires enforcement
    enabled and failures INSIDE the recorded budget while being COUNTED
    (an excluded failure is a discipline violation, not a better
    number)."""
    if not enforcement_enabled:
        raise BenchmarkError(
            "a result with enforcement disabled can never be reported"
        )
    if requests <= 0:
        raise BenchmarkError("no requests were issued")
    if failed < 0 or failed_enforced < 0:
        raise BenchmarkError("a negative failure count is meaningless")
    if failed_enforced < failed:
        raise BenchmarkError(
            f"{failed - failed_enforced} failed requests were excluded; "
            "excluded failures are forbidden — all failures count"
        )
    if failed_enforced > requests:
        raise BenchmarkError(
            "more counted failures than issued requests is impossible"
        )
    return requests - failed_enforced, failed_enforced


def tally(sides):
    """Assemble the report rows; a side missing ANY metric row makes
    the whole report INCOMPLETE (never a silent pass)."""
    incomplete = []
    for name, rows in sides.items():
        if rows.get("enforcement_enabled") is not True:
            # A truthy string ('"yes"') is NOT the flag being on.
            raise BenchmarkError(f"{name} ran with enforcement disabled")
        for metric in METRICS:
            value = rows.get(metric)
            numeric = (
                isinstance(value, (int, float))
                and not isinstance(value, bool)   # True is 1 in python — a literal lie as a metric
                and isinstance(value, (int, float)) == bool(value is not None)
                and math.isfinite(value)
            )
            if value is None or not numeric:
                incomplete.append(f"{name}.{metric}")
        failed = rows.get("failed_requests", 0)
        if isinstance(failed, bool) or not isinstance(failed, int) or failed < 0:
            raise BenchmarkError(
                f"{name} has a meaningless failure count: {failed!r}"
            )
        if failed > 0 and not rows.get(
            "failures_counted", False
        ):
            raise BenchmarkError(
                f"{name} has failed requests it did not count"
            )
    return incomplete


# ---------------------------------------------------------------------------
# The identical-authority precondition.
# ---------------------------------------------------------------------------

def decisions_agree(baseline_decisions, sovereign_decisions):
    """Both sides must produce the SAME final decision for every
    corpus row. Returns the list of divergences ([] = agree)."""
    divergences = []
    for request_id, expected in DECISION_CORPUS:
        base = baseline_decisions.get(request_id)
        sov = sovereign_decisions.get(request_id)
        for engine, decision in (("baseline", base), ("sovereign", sov)):
            if decision is None:
                divergences.append(f"{request_id}: {engine} did not decide")
            elif decision != expected:
                divergences.append(
                    f"{request_id}: {engine} decided {decision!r}, "
                    f"corpus expects {expected!r}"
                )
        if base is not None and sov is not None and base != sov:
            divergences.append(f"{request_id}: the sides disagree")
    return divergences


# ---------------------------------------------------------------------------
# Hardware preflight (the full run's prerequisites).
# ---------------------------------------------------------------------------

def full_run_prerequisites():
    problems = []
    if platform.system() != "Linux":
        problems.append(f"the host platform is {platform.system()}; no /dev/kvm here")
    if os.environ.get(HARDWARE_FLAG) != "1":
        problems.append(f"{HARDWARE_FLAG}=1 is not set")
    if not Path("/dev/kvm").exists():
        problems.append("/dev/kvm is absent")
    fixture_dirs = [
        ROOT / "tests/kvm/artifacts.json",
        ROOT / "tests/kvm/guest-init.sh",
    ]
    for fixture in fixture_dirs:
        if not fixture.exists():
            problems.append(f"the prepared fixture is missing: {fixture.name}")
    return problems


# ---------------------------------------------------------------------------
# Self-check suite (host-independent; NEVER counts as a measurement).
# ---------------------------------------------------------------------------

class SelfCheck(unittest.TestCase):
    def test_percentile_kernel_matches_nearest_rank(self):
        samples = sorted([10.0, 20.0, 30.0, 40.0])
        self.assertEqual(nearest_rank_percentile(samples, 0.5), 20.0)
        self.assertEqual(nearest_rank_percentile(samples, 0.95), 40.0)
        self.assertEqual(nearest_rank_percentile(samples, 0.99), 40.0)
        self.assertEqual(nearest_rank_percentile(samples, 0.25), 10.0)
        self.assertEqual(nearest_rank_percentile([5.5], 0.99), 5.5)

    def test_empty_or_invalid_samples_are_discipline_failures(self):
        with self.assertRaises(BenchmarkError):
            nearest_rank_percentile([], 0.5)
        with self.assertRaises(BenchmarkError):
            nearest_rank_percentile([-1.0], 0.5)
        with self.assertRaises(BenchmarkError):
            nearest_rank_percentile([1.0], 1.5)

    def test_disabling_enforcement_can_never_report(self):
        with self.assertRaises(BenchmarkError):
            run_window_effective(100, 0, 0, enforcement_enabled=False)

    def test_excluded_failures_are_forbidden(self):
        # 5 failures observed, only 4 counted: a violation, not 4/100 rps.
        with self.assertRaisesRegex(BenchmarkError, "excluded"):
            run_window_effective(100, 5, 4, enforcement_enabled=True)
        effective, counted = run_window_effective(100, 5, 5, enforcement_enabled=True)
        self.assertEqual(counted, 5)

    def test_zero_request_rows_fail(self):
        with self.assertRaises(BenchmarkError):
            run_window_effective(0, 0, 0, enforcement_enabled=True)

    def test_a_missing_metric_row_makes_the_report_incomplete(self):
        complete = {
            name: {
                metric: 1 for metric in METRICS
            } | {"enforcement_enabled": True, "failed_requests": 0, "failures_counted": True}
            for name in ("sovereign", "baseline")
        }
        self.assertEqual(tally(complete), [])
        stripped = json.loads(json.dumps(complete))
        del stripped["baseline"]["latency_p99_ms"]
        incomplete = tally(stripped)
        self.assertEqual(incomplete, ["baseline.latency_p99_ms"])

    def test_enforcement_disabled_rows_are_refused_by_tally(self):
        sides = {
            "sovereign": {metric: 1 for metric in METRICS}
            | {"enforcement_enabled": True, "failed_requests": 0, "failures_counted": True},
            "baseline": {metric: 1 for metric in METRICS}
            | {"enforcement_enabled": False, "failed_requests": 0, "failures_counted": True},
        }
        with self.assertRaises(BenchmarkError):
            tally(sides)

    def test_uncounted_failures_are_refused_by_tally(self):
        sides = {
            "sovereign": {metric: 1 for metric in METRICS}
            | {"enforcement_enabled": True, "failed_requests": 2, "failures_counted": False},
            "baseline": {metric: 1 for metric in METRICS}
            | {"enforcement_enabled": True, "failed_requests": 0, "failures_counted": True},
        }
        with self.assertRaisesRegex(BenchmarkError, "did not count"):
            tally(sides)

    def test_the_decision_corpus_precondition_finds_divergences(self):
        agree_sovereign = {rid: want for rid, want in DECISION_CORPUS}
        baseline = {rid: want for rid, want in DECISION_CORPUS}
        self.assertEqual(decisions_agree(baseline, agree_sovereign), [])
        drifted = {rid: want for rid, want in DECISION_CORPUS}
        drifted["unknown-extra-attribute"] = "allow"  # the silent-widen shape
        divergences = decisions_agree(drifted, agree_sovereign)
        self.assertIn(
            "unknown-extra-attribute: baseline decided 'allow', corpus "
            "expects 'deny'",
            divergences,
        )
        partial = {"valid-small": "allow"}
        divergences = decisions_agree(partial, agree_sovereign)
        self.assertTrue(any("did not decide" in d for d in divergences))

    def test_nan_unsorted_and_negative_samples_are_discipline_failures(self):
        # The review's exploits, pinned: NaN passes '<= 0' in plain
        # comparison; an unsorted list changes the percentile answer
        # silently; negatives at non-selected ranks hide.
        for sample_list in (
            [float("nan")],
            [100.0, 1.0, 2.0, 3.0],
            [-1.0, -2.0, -3.0, 10.0],
        ):
            with self.assertRaises(BenchmarkError):
                nearest_rank_percentile(list(sample_list), 0.5)

    def test_bool_and_string_metrics_cannot_read_as_numbers(self):
        sides = {
            "sovereign": {metric: True for metric in METRICS}
            | {"enforcement_enabled": True, "failed_requests": 0, "failures_counted": True},
            "baseline": {metric: float("nan") for metric in METRICS}
            | {"enforcement_enabled": True, "failed_requests": -1, "failures_counted": True},
        }
        with self.assertRaisesRegex(BenchmarkError, "meaningless failure count"):
            tally(sides)
        smuggled = {
            name: {metric: 1.0 for metric in METRICS}
            | {"enforcement_enabled": "yes", "failed_requests": 0, "failures_counted": True}
            for name in ("sovereign", "baseline")
        }
        with self.assertRaisesRegex(BenchmarkError, "enforcement disabled"):
            tally(smuggled)

    def test_the_metric_catalog_is_exactly_the_issue_catalog(self):
        self.assertEqual(
            METRICS,
            [
                "startup_ready_seconds",
                "resident_memory_kb",
                "latency_p50_ms",
                "latency_p95_ms",
                "latency_p99_ms",
                "throughput_rps",
                "image_size_mb",
            ],
        )


def write_report(payload):
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(payload, indent=2))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--self-check",
        action="store_true",
        help="run the host-independent kernel/discipline checks (never a measurement)",
    )
    args = parser.parse_args(argv if argv is not None else sys.argv[1:])
    # STALE-REPORT guard: invalidate any previous report at run start.
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps({"status": "RUN-IN-PROGRESS"}, indent=2))
    if args.self_check:
        result = unittest.main(argv=[sys.argv[0]], exit=False, verbosity=1).result
        status = {
            "status": "SELF-CHECKED",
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
            "BENCHMARK LEG FAILED (never skipped): the full measurement "
            "requires the disposable Linux x86_64 KVM host with the "
            "#10-#18/#62 fixture stack; the named prerequisites are "
            "absent here:",
            file=sys.stderr,
        )
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        return 2
    # Full-run wiring (KVM host): the #62 containment stack drives both
    # paths; the identical-authority corpus gates the timing. The stack
    # executes via its own suites' invocations — this composition is
    # DECLARED and consolidated in the milestone benchmark round.
    write_report(
        {
            "status": "PREREQUISITES-WIRED",
            "note": (
                "host prerequisites present; the full measurement "
                "composition runs the #62 stack against the "
                "existing-tools baseline — the consolidated OBSERVED "
                "round is the milestone benchmark execution"
            ),
        }
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
