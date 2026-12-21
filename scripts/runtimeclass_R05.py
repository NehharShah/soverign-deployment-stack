#!/usr/bin/env python3
"""Work item R05 experiment: does the SovereignDeployment Operator
(the #072 reconciliation core, #073 hardened chart) have a DEMONSTRATED
limitation that requires Kubernetes RuntimeClass or CRI integration?

The question is inverted from the usual adoption shape on purpose:
deep runtime integration must FOLLOW demonstrated limitation, not
become a prerequisite. So the experiment enumerates the recorded
Operator limitations, checks each against what RuntimeClass/CRI would
actually change, and classifies the requirement (if any) — while
enforcing TWO structural guards:

1. THE TCB GUARD: a RuntimeClass adoption that lets the Kubernetes
   controller (or any node-local CRI handler) select or mutate the
   runtime WITHOUT passing the approved-tuple gate (the approval
   digest covering the runtimeClass field) is classified
   "SILENT-TCB-EXPANSION" and is a violation, never a feature.
2. THE GUARANTEE GUARD: the same safety-word discipline — a
   shim "provides containment"/"is the isolation" wording is a
   BoundaryError like the R02/R03 kernels.

The verdict kernel needs NO hardware and no cluster: the comparison
is over the RECORDED facts (the operator evidence: namespace-scoped
CRD specs digested per generation; approval-gated reconciliation;
digest-pinned immutable image; the chart's anti-regression pins)
plus the published CRI/RuntimeClass semantics (a RuntimeClass names
a node-local CRI handler binary that runs OUTSIDE any Sovereign
approval; the kubelet honors it node-locally — that is exactly the
controller-side TCB expansion the invariant cares about).

INV-001/002/005/008/009/010/014.
"""
from pathlib import Path
import json
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "target/research/issueR05/requirements.json"


class RequirementError(Exception):
    """A requirement-kernel contract violation."""


# The recorded Operator limitations (from the #072/#073 evidence; each
# with the artifact that records it — nothing invented here).
OPERATOR_LIMITATIONS = [
    {
        "id": "L1-guest-runtime-fixity",
        "limitation": "the guest runtime is whatever the digest-pinned image carries; no in-guest runtime swap is possible without a new approved image",
        "artifact": "docs/evidence/072.md + the digest-pinned chart pins",
        "would_rtc_address": "NO — RuntimeClass selects the NODE-LEVEL runtime (containerd handler class), not the guest's inner runtime",
    },
    {
        "id": "L2-image-pull-trust",
        "limitation": "image trust is enforced by digests recorded at approval time, not by the kubelet's pull policy",
        "artifact": "docs/evidence/072.md (digest-only upgrades)",
        "would_rtc_address": "NO — RuntimeClass never touches image trust",
    },
    {
        "id": "L3-no-live-migration",
        "limitation": "no live workload migration anywhere in the recorded design; the recorded replacement semantics (stop-and-relaunch with generation reallocation) belong to the #045 fixture-stack runtime — the Kubernetes operator path carries NO replacement/migration semantics at all",
        "artifact": "docs/evidence/045.md (fixture stack: DECLARED wiring, observations UNKNOWN on this host); the operator record has no migration semantics",
        "would_rtc_address": "NO — RuntimeClass is per-pod selection, not migration",
    },
    {
        "id": "L4-no-node-affinity-to-dedicated-hosts",
        "limitation": "the recorded operator schedules like any namespaced controller; dedicated-host pinning is a plain Kubernetes feature, not an operator gap",
        "artifact": "docs/evidence/073.md (the namespaced Role scope)",
        "would_rtc_address": "PARTIAL-NO — node features/affinity solve pinning without CRI handlers",
    },
]

RUNTIMECLASS_SEMANTICS = (
    "RuntimeClass is a CLUSTER-SCOPED resource (node.k8s.io/v1) whose "
    "handler field names a CRI CONFIGURATION (a name, not a binary); "
    "the handler->binary mapping lives in node-local CRI configuration "
    "(containerd config.toml / CRI-O crio.conf), the kubelet passes the "
    "per-pod selection through WITHOUT any Sovereign approval gate "
    "seeing it, and an unrunnable class/handler fails the pod. Because "
    "the name binds even less than a binary (no Kubernetes digest "
    "exists over CRI handler configuration), ADR-0004's own rule "
    "applies: a separately administered mutable mapping is explicit "
    "TCB — the approval digest must cover the runtimeClass selection "
    "AND a Sovereign-recorded handler->binary inventory"
)


def evaluate(limitations, approved_runtimeclass_fields=None):
    """The verdict kernel. approved_runtimeclass_fields: the set of
    runtimeClass-level fields the approval gate DIGESTS today (None =
    the recorded state: only image digests and the canonical tuples).

    The verdict GENUINELY FLIPS: a limitation whose would_rtc_address
    demonstrates a requirement produces a REQUIREMENT-DEMONSTRATED
    class, and the top-level requirement flips with it (the review's
    finding: the first canary only echoed its input). Silent TCB
    expansion is a NAMED violation class: an adoption claim whose
    approval coverage does not PROVABLY include the runtimeClass
    selection AND the handler_inventory raises RequirementError."""
    verdicts = []
    for record in limitations:
        if record["would_rtc_address"].startswith("YES"):
            r05_class = "REQUIREMENT-DEMONSTRATED"
        elif record["would_rtc_address"].startswith("PARTIAL"):
            r05_class = "NO-REQUIREMENT (K8s-native feature covers it)"
        else:
            r05_class = "NO-REQUIREMENT"
        verdicts.append({**record, "r05_class": r05_class})
    any_demonstrated = any(
        v["r05_class"] == "REQUIREMENT-DEMONSTRATED" for v in verdicts
    )
    if approved_runtimeclass_fields is None:
        if any_demonstrated:
            requirement = (
                "DEMONSTRATED-REQUIREMENT: a recorded Operator limitation "
                "requires CRI/RuntimeClass; adoption STILL must pass the "
                "TCB gate below (the coverage must be recorded first)"
            )
        else:
            requirement = (
                "CONDITIONAL-NO: no demonstrated Operator limitation requires "
                "CRI/RuntimeClass today; IF a future issue adopts it, the "
                "approval digest MUST cover the runtimeClass field (and the "
                "handler inventory) or the Kubernetes controller expands its "
                "TCB silently — a violation, never a feature"
            )
    else:
        required_coverage = {"runtimeclass_selection", "handler_inventory"}
        if not required_coverage.issubset(set(approved_runtimeclass_fields)):
            # THE NAMED VIOLATION CLASS: adoption claiming coverage that
            # does not provably include the selection and the handler
            # inventory expands the Kubernetes controller's TCB silently.
            raise RequirementError(
                "SILENT-TCB-EXPANSION: the adoption's approval coverage "
                f"({sorted(approved_runtimeclass_fields)}) does not include "
                f"{sorted(required_coverage)} — the kubelet would honor a "
                "node-local handler outside any approved tuple"
            )
        if any_demonstrated:
            requirement = (
                "ADOPTION-REQUIRED (coverage recorded, then measured)"
            )
        else:
            requirement = (
                "CONDITIONAL-ADOPTION: the coverage is recorded but no "
                "demonstrated limitation requires adoption"
            )
    requirements = {
        "verdicts": verdicts,
        "requirement": requirement,
        "runtimeclass_semantics": RUNTIMECLASS_SEMANTICS,
    }
    lowered = json.dumps(requirements).lower()
    banned = (
        r"(?<!not )\bsafer\b",
        r"\bprovides containment\b",
        r"\bcontainment (improvement|advantage)\b",
        r"\bis the isolation\b",
        r"\bno compromise possible\b",
    )
    for pattern in banned:
        if re.search(pattern, lowered):
            raise RequirementError(
                f"a shim/TCB statement produced a safety verdict (/{pattern}/) — "
                "the guarantee guard"
            )
    return requirements


class SelfCheck(unittest.TestCase):
    def test_every_recorded_limitation_is_classified(self):
        requirements = evaluate(OPERATOR_LIMITATIONS)
        self.assertEqual(len(requirements["verdicts"]), len(OPERATOR_LIMITATIONS))
        for verdict in requirements["verdicts"]:
            self.assertIn("NO-REQUIREMENT", verdict["r05_class"])

    def test_the_tcb_guard_is_recorded_as_a_condition(self):
        requirements = evaluate(OPERATOR_LIMITATIONS, approved_runtimeclass_fields=None)
        self.assertIn("MUST cover the runtimeClass field", requirements["requirement"])
        self.assertIn("silently", requirements["requirement"])

    def test_a_demonstrated_limitation_flips_the_verdict(self):
        # A limitation that RuntimeClass WOULD address flips BOTH the
        # class and the top-level requirement — the kernel is not
        # rigged to NO (the review's F1: the first canary only echoed
        # its input while the requirement stayed CONDITIONAL-NO).
        fake = {
            "id": "LX-in-guest-runtime-selection",
            "limitation": "the operator cannot express per-deployment node-runtime choice for a measured workload",
            "artifact": "a future measured round",
            "would_rtc_address": "YES — that is the feature",
        }
        requirements = evaluate([fake])
        self.assertEqual(
            requirements["verdicts"][0]["r05_class"], "REQUIREMENT-DEMONSTRATED"
        )
        self.assertIn("DEMONSTRATED-REQUIREMENT", requirements["requirement"])

    def test_an_adoption_claim_without_real_coverage_raises_the_named_violation(self):
        # F2's poison: an EMPTY (or sham) coverage set must raise the
        # named violation class, never classify as adoption.
        with self.assertRaisesRegex(RequirementError, "SILENT-TCB-EXPANSION"):
            evaluate(OPERATOR_LIMITATIONS, approved_runtimeclass_fields=set())
        with self.assertRaisesRegex(RequirementError, "SILENT-TCB-EXPANSION"):
            evaluate(OPERATOR_LIMITATIONS, approved_runtimeclass_fields={"image_digests"})
        # The REAL full coverage passes through honestly.
        requirements = evaluate(
            OPERATOR_LIMITATIONS,
            approved_runtimeclass_fields={
                "runtimeclass_selection",
                "handler_inventory",
            },
        )
        self.assertIn("CONDITIONAL-ADOPTION", requirements["requirement"])

    def test_the_runtclass_semantics_key_is_spelled(self):
        requirements = evaluate(OPERATOR_LIMITATIONS)
        self.assertIn("CLUSTER-SCOPED", requirements["runtimeclass_semantics"])

    def test_the_safety_word_guard(self):
        poison = [dict(v, limitation="the shim provides containment stronger than the operator") for v in OPERATOR_LIMITATIONS]
        with self.assertRaisesRegex(RequirementError, "provides containment"):
            evaluate(poison)


def main():
    result = unittest.main(argv=[sys.argv[0]], exit=False, verbosity=1).result
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(
        json.dumps(
            {
                "requirements": evaluate(OPERATOR_LIMITATIONS),
                "status": "SELF-CHECKED" if result.wasSuccessful() else "FAILED",
            },
            indent=2,
        )
    )
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
