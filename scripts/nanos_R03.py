#!/usr/bin/env python3
"""Work item R03 experiment: the NANOS candidate evaluated under the
SAME host boundary, with the issue's two explicit refusals enforced
as guarded language:

1. a single-process model and/or an ASLR flag is NEVER a host
   containment guarantee (the issue's warning, made structural);
2. "runs ordinary binaries" is a COMPATIBILITY claim, measured by a
   built+executed round — not recorded here.

Nanos facts as published (nanovms; op tooling; upstream README/docs):
unmodified Linux ELF binaries, a single-address-space single-process
kernel, virtio device drivers, KVM/cloud platform targets, and the
`op` image packaging story. Facts that are in doubt stay labeled
(ASLR behavior per version is recorded UNKNOWN-UPTO-ROUND).

INV-001/002/005/008/009/010/014.
"""
from pathlib import Path
import json
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "target/research/issueR03/profile.json"


class BoundaryError(Exception):
    """A boundary-scoring contract violation."""


BOUNDARY_REQUIREMENTS = [
    "attacker-full-guest assumption kept (INV-001)",
    "no general external NIC; single controlled transport",
    "host-owned endpoints, no passthrough filesystem (INV-003/008)",
    "no ambient metadata credentials (INV-009)",
    "bounded per-operation byte constraints (INV-005 class)",
    "fresh scratch; host root immutable (INV-008)",
]

NANOS_FACTS = {
    "binary_compatibility": "unmodified Linux ELF binaries are the published pitch (the published claim — measured only by a built+executed round)",
    "process_model": "single-address-space, single-process kernel; no multi-tenant sharing inside the guest",
    "network_transport": "the published documentation story is virtio-net; the published tree ALSO carries a full virtio-vsock driver + AF_VSOCK since 2024 (maturity UNKNOWN-UPTO-DEVICE-ROUND for this boundary)",
    "debug_story": "published dynamic tracing EXISTS (the strace klib in the tree; `ops run --trace` with filters and `--syscall-summary`, 'much like strace -c') plus serial console and GDB remote attach",
    "mitigations": "ASLR/kaslr existence and shape are settled upstream (runtime/aslr.c; the boot path runs kaslr(); the no-kaslr build knob exists); version-specific behavior stays UNKNOWN-UPTO-ROUND",
    "guest_compromise_assumption": "unchanged: Nanos is still the guest; its kernel code runs at the boundary's guest privilege",
}

# The safety-word ban: word-boundary patterns with a negation
# allowance. A fixed-pattern lint CANNOT catch synonyms ("shrinked
# kernel -> smaller chance of escape") — that residual is DISCLOSED
# in the kernel docstring and the evidence; review carries it.
SAFETY_CLAIM_PATTERNS = (
    r"(?<!not )\bsafer\b",
    r"(?<!not a )\bprevention claim\b",
    r"\bprevents compromise\b",
    r"\bprovides containment\b",
    r"\bcontainment (improvement|advantage)\b",
    r"\bimproved containment\b",
    r"\bsuperior containment\b",
    r"\bno compromise (possible|is possible)\b",
    r"(?<!not )\bhardened (than|versus|vs\b)",
    # R03's own trap: the single-process/ASLR flag promoted into
    # host-containment evidence.
    r"\b(contained|isolated) (because|by) (the |its )?single.process\b",
    r"\b(aslr|ASLR) (provides?|proving?)\b",
    r"\bsingle.process model (is|provides) (the |a )?containment\b",
)


def profile_candidate(facts):
    scored = {
        BOUNDARY_REQUIREMENTS[0]: "standing assumption — unchanged",
        BOUNDARY_REQUIREMENTS[1]: "at risk: virtio-net only in the published story; a transport change is a core surprise",
        BOUNDARY_REQUIREMENTS[2]: "unchanged — host endpoint ownership holds",
        BOUNDARY_REQUIREMENTS[3]: "unchanged — no metadata route exists in either guest",
        BOUNDARY_REQUIREMENTS[4]: "adapter-enforced per transfer (the byte-bounded kernel)",
        BOUNDARY_REQUIREMENTS[5]: "unchanged — the #044-#047 host-side contract",
    }
    verdict = {
        "scored_boundary_requirements": scored,
        "compat": {
            "binary compatibility": facts["binary_compatibility"],
            "process model": facts["process_model"],
            "host endpoint ownership": "unchanged — the device model still terminates on the host",
        },
        "debugging": {
            "tool access": facts["debug_story"],
            "impact": "the #18-style attack-path debugging round would cost more effort — a COST statement, not a prevention claim",
        },
        "mitigations": {
            "flags": facts["mitigations"],
            "boundary verdict": (
                "a single-process model and an ASLR flag are GUEST-INTERNAL "
                "engineering choices; the boundary's guarantees live in the "
                "HOST contract (#10-#18, #044-#048) and are not produced "
                "by the guest's internal design"
            ),
        },
        "standing_assumption": facts["guest_compromise_assumption"],
        "image_size": "reduced (the published motivation) — weightless in the boundary calculus",
        "startup": "reduced (the published motivation) — weightless in the boundary calculus",
    }
    lowered = " | ".join(f"{k} = {v}" for k, v in verdict.items()).lower()
    for pattern in SAFETY_CLAIM_PATTERNS:
        if re.search(pattern, lowered):
            raise BoundaryError(
                f"a size/tool/model metric produced a safety verdict (/{pattern}/) — "
                "the issue's core rule"
            )
    return verdict


class SelfCheck(unittest.TestCase):
    def test_all_boundary_requirements_scored(self):
        profile = profile_candidate(NANOS_FACTS)
        scored = profile["scored_boundary_requirements"]
        self.assertEqual(len(scored), len(BOUNDARY_REQUIREMENTS))
        for requirement in BOUNDARY_REQUIREMENTS:
            self.assertIn(requirement, scored)
        self.assertIn("unchanged", profile["standing_assumption"])

    def test_honest_wordings_pass(self):
        profile_candidate(NANOS_FACTS)

    def test_single_process_promoted_to_containment_is_refused(self):
        poison = {
            **NANOS_FACTS,
            "process_model": "single-process model is the containment guarantee",
        }
        with self.assertRaisesRegex(BoundaryError, "single.process model"):
            profile_candidate(poison)

    def test_aslr_flag_promoted_to_containment_is_refused(self):
        poison = {
            **NANOS_FACTS,
            "mitigations": "ASLR provides the isolation the host boundary claims",
        }
        with self.assertRaisesRegex(BoundaryError, "aslr"):
            profile_candidate(poison)

    def test_safer_wording_is_refused(self):
        poison = {
            **NANOS_FACTS,
            "binary_compatibility": "smaller binary is safer than a distro",
        }
        with self.assertRaisesRegex(BoundaryError, "safer"):
            profile_candidate(poison)


def main():
    result = unittest.main(argv=[sys.argv[0]], exit=False, verbosity=1).result
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(
        json.dumps(
            {
                "profile": profile_candidate(NANOS_FACTS),
                "boundary_requirements": BOUNDARY_REQUIREMENTS,
                "status": "SELF-CHECKED" if result.wasSuccessful() else "FAILED",
            },
            indent=2,
        )
    )
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
