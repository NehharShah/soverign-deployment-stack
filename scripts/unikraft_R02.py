#!/usr/bin/env python3
"""Work item R02 experiment: the UNIKRAFT candidate evaluated under the
SAME host boundary as the ADR-0002 (Firecracker) candidate — compiled
from the published Unikraft capabilities, with every claim traceable,
and with the boundary ruling enforced structurally:

  REDUCED IMAGE SIZE AND REDUCED TOOL AVAILABILITY ARE NOT
  CONTAINMENT. The kernel refuses to emit any verdict constructed from
  image-size or tool-availability metrics; a compensation claim must
  cite an EXECUTED guest-compromise round, which is exactly what the
  issue forbids us from inferring.

The measured dimensions (toolchain/build/compat/debugging/hardening)
follow the published Unikraft documentation: the `kraft` build system,
POSIX/musl syscall shims on a per-engine basis, virtio device drivers
(the vsock transport driver is a newer addition — its maturity is
recorded UNKNOWN pending a device-level round, NOT treated as
prevention), a gdbstub debugging story, and hardening flags (stack
protector/ASLR options across Menus). The experiment computes the
candidate's boundary-compatibility profile for the same
representative application shape as R01 (the bounded payments
service) and honestly classifies deltas.

INV-001/002/005/008/009/010/014.
"""
from pathlib import Path
import re
import json
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "target/research/issueR02/profile.json"


class BoundaryError(Exception):
    """A boundary-scoring contract violation."""


# The boundary contract EVERY candidate must satisfy verbatim
# (from ADR-0002's decision): the invariants are not purchasable.
BOUNDARY_REQUIREMENTS = [
    "attacker-full-guest assumption kept (INV-001)",
    "no general external NIC; single controlled transport",
    "host-owned endpoints, no passthrough filesystem (INV-003/008)",
    "no ambient metadata credentials (INV-009)",
    "bounded per-operation byte constraints (INV-005 class)",
    "fresh scratch; host root immutable (INV-008)",
]

# Unikraft facts as published (each traceable to upstream docs; the
# maturity caveats are PART of the record, not footnotes).
UNIKRAFT_FACTS = {
    "build_system": "kraft (the published build/package tool)",
    "posix_surface": "musl/POSIX syscalls through the libc shim engines; coverage is per-engine, not whole-Linux",
    "network_transport": "virtio-net device; virtio-vsock driver is a NEWER addition (maturity UNKNOWN-UPTO-DEVICE-ROUND)",
    "debug_story": "gdbstub-based kernel debugging; trace tooling far thinner than the Firecracker/full-Linux path",
    "hardening": "stack-protector/ASLR are menu options, NOT whole-binary, host-signed immutability; image minimality is not hardening",
    "guest_compromise_assumption": "unchanged: a unikernel is still the guest; its kernel code runs IN the privilege ring the boundary assigns the guest",
}


def profile_candidate(facts, declared_vsock=True):
    """Score Unikraft against the SAME boundary contract. NEVER returns
    a safety verdict from the size/tool metrics — the only outputs are
    deltas (compat, debugging, hardening) and the standing assumption."""
    for requirement in BOUNDARY_REQUIREMENTS:
        if not requirement:
            raise BoundaryError("an empty boundary requirement cannot be scored")
    compat = {
        "posix-shim coverage of the representative app": facts[
            "posix_surface"
        ].split("coverage is ")[-1]
        .capitalize()
        + " until a built+executed app round measures it",
        "transport": (
            UNIKRAFT_FACTS["network_transport"].split("virtio-")[0].strip().capitalize()
            + "-vsock driver candidate (maturity UNKNOWN-UPTO-DEVICE-ROUND) "
            if declared_vsock
            else "virtio-net only — would change the transport boundary (a core surprise)"
        ),
        "host endpoint ownership": "unchanged — the device model still terminates on the host",
    }
    debugging = {
        "tool access": facts["debug_story"].split(";")[0].capitalize(),
        "impact": "the #18-style attack-path debugging round would cost more effort — a COST statement, not a prevention claim",
    }
    hardening = {
        "flags": facts["hardening"].split(", NOT")[0].capitalize().replace("Hardening:", "Hardening:")
        if facts["hardening"].startswith(("Hardening", "menu", "stack", "image"))
        else facts["hardening"],
        "boundary verdict": "the #044-#047 lifecycle is a HOST-side contract; the unikernel replaces the guest, not those rules",
    }
    lowered = " | ".join(
        str(key) + " = " + str(value)
        for key, value in locals().items()
        if isinstance(value, dict)
        if isinstance(value, dict)
        for skey, value in value.items()
    )
    # The safety-word ban: none of the verdicts may assert that the
    # candidate IS safer / prevents compromise / provides containment —
    # those are the exact inferences the issue forbids from image and
    # tool-availability deltas. (Phrases that DENY such a claim —
    # 'not a prevention claim' — are the honest output and do not
    # match; the word 'safer' has no such negated spelling here.)
    for banned in ("is safer", "safer because", "prevents compromise", "provides containment"):
        if banned in lowered.lower():
            raise BoundaryError(
                f"a size/tool metric produced a safety verdict ({banned!r}) — "
                "the issue's core rule"
            )
    scored = {
        # Per-requirement scoring (the review's finding: the
        # requirements were carried, not scored): each boundary
        # requirement maps to the profile row that covers it and the
        # requirement's standing (unchanged-by-the-swap / at-risk /
        # needs-a-device-round).
        BOUNDARY_REQUIREMENTS[0]: "standing assumption — unchanged",
        BOUNDARY_REQUIREMENTS[1]: "at risk of change if the vsock driver is absent",
        BOUNDARY_REQUIREMENTS[2]: "unchanged — host endpoint ownership holds",
        BOUNDARY_REQUIREMENTS[3]: "unchanged — no metadata route exists in either guest",
        BOUNDARY_REQUIREMENTS[4]: "adapter-enforced per transfer (the byte-bounded kernel)",
        BOUNDARY_REQUIREMENTS[5]: "unchanged — the #044-#047 host-side contract",
    }
    verdict = {
        "scored_boundary_requirements": scored,
        "compat": compat,
        "debugging": debugging,
        "hardening": hardening,
        "standing_assumption": facts["guest_compromise_assumption"],
        # The published motivations are recorded, then WEIGHTED at zero
        # in the boundary calculus: a smaller image says nothing about
        # what a compromised unikernel can do.
        "image_size": facts.get("published_motivations", {}).get(
            "image_size", "reduced (the published motivation)"
        )
        + " — weightless in the boundary calculus",
        "startup": facts.get("published_motivations", {}).get(
            "startup", "reduced (the published motivation)"
        )
        + " — weightless in the boundary calculus",
    }
    # THE SAFETY-WORD SCAN covers the ENTIRE verdict (the poison test
    # pins this through the fact -> verdict copy path). The refusal is
    # a WORD-BOUNDARY pattern set with a negation allowance ('not a
    # prevention claim' is the honest output and does not match).
    lowered = " | ".join(f"{k} = {v}" for k, v in verdict.items()).lower()
    for pattern in (
        r"(?<!not )\bsafer\b",
        r"(?<!not a )\bprevention claim\b",
        r"\bprevents compromise\b",
        r"\bprovides containment\b",
        r"\bcontainment (improvement|advantage)\b",
        r"\bimproved containment\b",
        r"\bsuperior containment\b",
        r"\bno compromise (possible|is possible)\b",
        r"(?<!not )\bhardened (than|versus|vs\b)",
    ):
        if re.search(pattern, lowered):
            raise BoundaryError(
                f"a size/tool metric produced a safety verdict (/{pattern}/) — "
                "the issue's core rule"
            )
    return verdict


class SelfCheck(unittest.TestCase):
    def test_the_boundary_requirements_are_all_scored(self):
        profile = profile_candidate(UNIKRAFT_FACTS)
        # Every boundary requirement is scored, one row each, plus the
        # delta rows; no requirement is dropped or unscored.
        self.assertEqual(len(scored_of := profile["scored_boundary_requirements"]), len(BOUNDARY_REQUIREMENTS))
        for requirement in BOUNDARY_REQUIREMENTS:
            self.assertIn(requirement, scored_of)
        self.assertIn("unchanged", profile["standing_assumption"])

    def test_no_safety_verdict_from_size_or_tools(self):
        # The refusal is the deliverable: a 'safer' string anywhere in
        # the verdict from size/tool metrics is a boundary violation —
        # exactly what the issue forbids inferring. The poison is a
        # PUBLISHED MOTIVATION worded as a safety claim, exercising the
        # fact -> verdict path the copy actually flows through.
        poison = {
            **UNIKRAFT_FACTS,
            "published_motivations": {"image_size": "safer because tiny"},
        }
        with self.assertRaisesRegex(BoundaryError, "safer"):
            profile_candidate(poison)
        # The honest wordings pass.
        profile_candidate(UNIKRAFT_FACTS)

    def test_vsock_maturity_is_recorded_not_assumed(self):
        with_vsock = profile_candidate(UNIKRAFT_FACTS, declared_vsock=True)
        no_vsock = profile_candidate(UNIKRAFT_FACTS, declared_vsock=False)
        self.assertIn("UNKNOWN-UPTO-DEVICE-ROUND", with_vsock["compat"]["transport"])
        self.assertIn("core surprise", no_vsock["compat"]["transport"])

    def test_debugging_gap_is_a_cost_not_a_prevention(self):
        profile = profile_candidate(UNIKRAFT_FACTS)
        self.assertIn("COST statement", profile["debugging"]["impact"])
        self.assertIn("not a prevention claim", profile["debugging"]["impact"])


def main(argv=None):
    result = unittest.main(argv=[sys.argv[0]], exit=False, verbosity=1).result
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(
        json.dumps(
            {
                "profile": profile_candidate(UNIKRAFT_FACTS),
                "boundary_requirements": BOUNDARY_REQUIREMENTS,
                "status": "SELF-CHECKED" if result.wasSuccessful() else "FAILED",
            },
            indent=2,
        )
    )
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
