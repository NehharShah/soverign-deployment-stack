#!/usr/bin/env python3
"""Work item H01 experiment: the theorem-mirror for the Verus spike's
NAMED THEOREM (tightened_match_is_contained — see
tests/research/verus_h01/src/lib.rs), executed exhaustively over the
bounded domain, PLUS the issue's second acceptance made structural:

  A MODEL MISSING UNKNOWN CONSTRAINTS CANNOT JUSTIFY IMPLEMENTATION
  MONOTONICITY: the mirror refuses to extend the fragment over
  constraint kinds outside the named spec — a monotonicity claim
  whose model admits unknown families is refused, not produced.

The maintenance-effort comparison (the third acceptance item) is
carried as data in the effort ledger below, against the two
already-shipped verification points (the #079 compiled-policy
property and the #080 Kani spike).

INV-001/004/005/011/012/014.
"""
from pathlib import Path
import json
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "target/research/issueH01/theorem-mirror.json"

THEOREM = {
    "name": "tightened_match_is_contained",
    "fragment": "byte-bounded constraint comparison (MaxRequestBytes/MaxResponseBytes)",
    "spec": "admits(value, limit) == 0 <= value <= limit  (mirrors the compiled `context.{field} <= limit` clause)",
    "artifact": "tests/research/verus_h01/src/lib.rs (gated; the verus toolchain supplies verification)",
}

MAINTENANCE_LEDGER = [
    {
        "instrument": "verus (this evaluation)",
        "effort": "the toolchain is a nightly FORK with its own rustc — every bump re-attracts the whole compile chain; the spec must track src/compile.rs's clause MANUALLY (no differential link)",
    },
    {
        "instrument": "the #079 compiled-policy property (shipped)",
        "effort": "zero new toolchain; runs in the workspace CI; fails on compile.rs mutations at both boundaries",
    },
    {
        "instrument": "the #080 Kani spike (shipped)",
        "effort": "gated like this one; harness shipped, proofs UNKNOWN-UPTO-TOOLCHAIN",
    },
]


class ModelError(Exception):
    """A fragment-boundary violation (a model over-claiming)."""


def admits(value, limit):
    return 0 <= value <= limit


def mirror_monotonicity(domain=256):
    """The exhaustive mirror: tightened admits a subset of loose for
    every (limit, value) in the bounded domain. Returns the checked
    count and any counterexample."""
    counterexamples = []
    checked = 0
    for loose in range(1, domain):
        for value in range(-1, domain):
            for tight in range(0, loose):
                if admits(value, tight) and not admits(value, loose):
                    counterexamples.append((value, tight, loose))
                checked += 1
    return checked, counterexamples


def justify_implementation_monotonicity(model_kinds):
    """The issue's second acceptance, structural: the fragment's model
    covers ONLY the named kinds; a model claiming to justify the
    IMPLEMENTATION's monotonicity must ALSO deny the unknown kinds —
    an unknown kind admitted into the model silently produces a
    verdict the mirror cannot stand behind."""
    known_kinds = {"max_request_bytes", "max_response_bytes"}
    unknown = [
        kind for kind in model_kinds
        if kind not in known_kinds and not kind.startswith("unknown:")
    ]
    if unknown:
        raise ModelError(
            f"the model admits unknown constraint kinds {sorted(unknown)} — "
            "a model missing unknown constraints cannot justify "
            "implementation monotonicity"
        )
    if any(kind.startswith("unknown:") for kind in model_kinds):
        return (
            "REFUSED-FOR-UNKNOWN-FAMILIES: monotonicity is proven for the "
            "byte-bounded fragment ONLY; the unknown families are outside "
            "the model and their implementation behavior is NOT justified "
            "by this proof"
        )
    return "IMPLEMENTATION-MONOTONICITY-JUSTIFIED-FOR-THE-FRAGMENT"


class SelfCheck(unittest.TestCase):
    def test_the_mirror_finds_no_counterexample(self):
        checked, counterexamples = mirror_monotonicity()
        self.assertGreater(checked, 100000, "the exhaustive mirror is real")
        self.assertEqual(counterexamples, [])

    def test_the_fragment_refuses_unknown_constraint_families(self):
        with self.assertRaisesRegex(ModelError, "cannot justify"):
            justify_implementation_monotonicity(
                ["max_request_bytes", "max_tokens_per_second"]
            )

    def test_the_unknown_family_marker_yields_the_honest_refusal(self):
        verdict = justify_implementation_monotonicity(
            ["max_request_bytes", "unknown:power_level"]
        )
        self.assertIn("REFUSED-FOR-UNKNOWN-FAMILIES", verdict)
        self.assertIn("NOT justified", verdict)

    def test_the_fragment_only_yields_the_justified_verdict_when_complete(self):
        self.assertEqual(
            justify_implementation_monotonicity(
                ["max_request_bytes", "max_response_bytes"]
            ),
            "IMPLEMENTATION-MONOTONICITY-JUSTIFIED-FOR-THE-FRAGMENT",
        )

    def test_the_maintenance_ledger_compares_all_three(self):
        self.assertEqual(len(MAINTENANCE_LEDGER), 3)
        for entry in MAINTENANCE_LEDGER:
            self.assertTrue(entry["effort"].strip())


def main():
    result = unittest.main(argv=[sys.argv[0]], exit=False, verbosity=1).result
    checked, counterexamples = mirror_monotonicity()
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(
        json.dumps(
            {
                "theorem": THEOREM,
                "mirror_checked": checked,
                "counterexamples": counterexamples,
                "fragment_verdict": justify_implementation_monotonicity(
                    ["max_request_bytes", "max_response_bytes"]
                ),
                "maintenance_ledger": MAINTENANCE_LEDGER,
                "status": "SELF-CHECKED" if result.wasSuccessful() else "FAILED",
            },
            indent=2,
        )
    )
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
