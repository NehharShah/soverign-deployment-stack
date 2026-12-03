#!/usr/bin/env python3
"""Work item H02 study: map Sovereign's authority elements onto seL4
kernel capabilities and capDL objects — and record EXACTLY where the
kernel capability topology STOPS and the semantic broker remains
trusted, with the transfer rule enforced structurally:

  KERNEL PROOF DOES NOT TRANSFER TO HTTP/SQL BUSINESS OPERATIONS. A
  claim worded as the kernel capability proof covering a business
  operation is a StudyError, wherever it lands.

Mapping ground rules (upstream seL4 semantics, stated for check): a
seL4 capability is an unforgeable kernel token granting specific
rights on a specific kernel object (endpoint, frame, CNode, ...);
capability space is a per-process CNode tree; reveal/derive is
kernel-recorded; a process capable of DELETE never regains a
capability. The mapping class: KERNEL-EXPRESSIBLE (endpoint
rights = the connector's single-service tuples; frames = the byte-
bounded buffers; ASID pools/VS = the workload identity grounding),
CAPDL-EXPRESSIBLE (the same as an object GRAPH), and TRUSTED-BROKER
(the business decisions: is THIS request authorized — the cedar
policy, the grant ledger arithmetic, the approval digests — none of
which any kernel capability expresses).

INV-001/004/005/011/012/014.
"""
from pathlib import Path
import json
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "target/research/issueH02/mapping.json"


class StudyError(Exception):
    """A study-contract violation."""


# The transfer guard: kernel-proof words as business-op coverage.
TRANSFER_PATTERNS = (
    # ALL pattern text is LOWERCASE: the scan runs on lowered text, so
    # an uppercase anchor (capDL, HTTP, SQL) NEVER fires — the review's
    # dead-anchor finding (the R04 class, twice now).
    r"(?<!not )\bsel4\b.{0,80}\bproves\b.{0,80}\b(http|sql|business|connector|policy)\b",
    r"\bkernel proof (covers|validates|extends to) the (http|sql|business|connector|policy)\b",
    r"\bcapdl (covers|validates) the (business|http|sql)\b",
    r"\bformally verified .{0,40}(authorization|policy) decisions\b",
)

MAPPING = [
    # (element, kernel-rooted?, the seL4/capDL counterpart, the residual trust)
    (
        "workload identity (the host-established principal)",
        True,
        "an unforgeable endpoint capability -- talking TO the endpoint constitutes the identity; no header spoofing surface",
        "the mapping INTO the endpoint (which workload gets which capability at boot) is the host/startup code -- trusted, kernel-expressed only",
    ),
    (
        "single-service connector tuples (destination, scopes, digest)",
        True,
        "endpoint + frame capabilities with the rights bits; the tuple's DIGEST is not representable -- the capability covers transport reach, not the semantic envelope",
        "the digest match and the semantic scope check stay in the connector (trusted broker)",
    ),
    (
        "byte-bounded constraints (max_request/response)",
        True,
        "frame sizes bound the buffer; a smaller frame cannot carry a larger body",
        "application-level byte accounting across MULTIPLE transfers stays broker-side (per-operation budgets are not kernel objects)",
    ),
    (
        "grant ledger arithmetic (reserve/commit/expire)",
        False,
        "no kernel object expresses a cumulative budget over time; a capability is stateless about use",
        "ENTIRELY trusted broker (the #048 semantics); kernel proof contributes nothing here",
    ),
    (
        "policy decisions (cedar evaluation)",
        False,
        "the kernel has no notion of an HTTP request path or a cedar policy",
        "ENTIRELY trusted broker; the seL4 proof, at any TCB scale, covers the CAPABILITY MACHINERY not the decision",
    ),
    (
        "approval state (digests, human signoff)",
        False,
        "stored in untyped frames at kernel best",
        "ENTIRELY trusted broker",
    ),
]


def build_mapping():
    mapping = []
    for element, kernel_rooted, counterpart, residual in MAPPING:
        mapping.append({
            "element": element,
            "kernel_expressible": kernel_rooted,
            "counterpart": counterpart,
            "residual_trust": residual,
        })
    return {"mapping": mapping}


def check_no_transfer(text):
    lowered = text.lower()
    for pattern in TRANSFER_PATTERNS:
        if re.search(pattern, lowered):
            raise StudyError(
                f"kernel-proof-to-business-transfer wording (/{pattern}/) — "
                "the kernel capability proof does not cover business "
                "operations without a proof obligation"
            )
    return text


class SelfCheck(unittest.TestCase):
    def test_every_element_is_classified(self):
        report = build_mapping()
        self.assertEqual(len(report["mapping"]), 6)
        kernel_rooted = [m for m in report["mapping"] if m["kernel_expressible"]]
        self.assertEqual(len(kernel_rooted), 3)
        for element in kernel_rooted:
            self.assertTrue(element["residual_trust"].strip(), "every kernel-rooted element still records its residual trust")

    def test_the_broker_elements_are_named(self):
        report = build_mapping()
        broker = [m["element"] for m in report["mapping"] if not m["kernel_expressible"]]
        self.assertEqual(
            broker,
            [
                "grant ledger arithmetic (reserve/commit/expire)",
                "policy decisions (cedar evaluation)",
                "approval state (digests, human signoff)",
            ],
        )

    def test_transfer_wording_is_refused(self):
        with self.assertRaisesRegex(StudyError, "proof obligation"):
            check_no_transfer("the seL4 proof even proves the HTTP connector's authorization")
        with self.assertRaisesRegex(StudyError, "cover"):
            check_no_transfer("kernel proof covers the business policy decisions")
        with self.assertRaisesRegex(StudyError, "formally verified"):
            check_no_transfer("formally verified authorization decisions end to end")
        # The dead-anchor class (the review's HIGH): the capDL branch
        # and the http/sql alternatives must fire on LOWERED text.
        with self.assertRaisesRegex(StudyError, "cover"):
            check_no_transfer("capDL covers the business operations")
        with self.assertRaisesRegex(StudyError, "validates"):
            check_no_transfer("capDL validates the HTTP connector")
        with self.assertRaisesRegex(StudyError, "sel4"):
            check_no_transfer("sel4 proves the http layer")

    def test_honest_negations_pass(self):
        check_no_transfer("the kernel proof does NOT prove the business operations")
        check_no_transfer("there is no proof obligation carried from seL4 to SQL")


def main():
    result = unittest.main(argv=[sys.argv[0]], exit=False, verbosity=1).result
    mapping = build_mapping()
    check_no_transfer(json.dumps(mapping))
    (ROOT / "target/research/issueH02/mapping.json").parent.mkdir(parents=True, exist_ok=True)
    (ROOT / "target/research/issueH02/mapping.json").write_text(
        json.dumps({**mapping, "status": "SELF-CHECKED" if result.wasSuccessful() else "FAILED"}, indent=2)
    )
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
