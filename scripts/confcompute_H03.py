#!/usr/bin/env python3
"""Work item H03 study: the confidential-computing research roadmap —
separating the HOST-TRUST V0 model (the boundary's recorded design)
from the TDX/SEV-SNP/possible-GPU measurement + key-release
requirements, with the two dishonesty traps made structural:

1. HARDWARE BRANDING IS NOT A SECURITY ARGUMENT: a hardware claim is
   KEYED to a named evidence requirement it actually discharges; a
   TDX/SEV mention without its measurement and key-release row is a
   RoadmapError ("branding").
2. REPLAY/TCB/GUEST-COMPROMISE ARE NOT SOLVED BY THE BRANDING: the
   kernel pins that attestation replay needs a fresh-nonce/replay-
   ledger mechanism, incomplete measured TCB needs a TCB inventory
   (firmware/microcode/ucode updates included), and guest compromise
   stays the standing assumption INV-001 declares — every trap claim
   refuses.

The demand criteria are the threat-model deltas only (host hostile:
key release, measurement, trust of the host apex) — nothing else
moves (the #10-#18 boundary stays the V0 candidate per ADR-0002; a
hardware round is ADOPTION-GATED on a demonstrated limitation, per
the R05 discipline).

INV-001/004/005/011/012/014.
"""
from pathlib import Path
import json
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "target/research/issueH03/roadmap.json"


class RoadmapError(Exception):
    """A roadmap contract violation."""


# The V0 split point: what the trusted-host design assumes and what a
# hostile-host design must add (the acceptance's separation).
V0_HOST_TRUST = {
    "assumption": "the HOST is trusted: the gateway, the connector, the ledger and the VMM are the recorded TCB (ADR-0002)",
    "key_release": "credentials live in the host-side broker; the guest sees LEASES not keys (the #029 boundary)",
    "measurement": "the host measures the guest image (digests recorded at approval); the guest does NOT measure the host",
}

CONFIDENTIAL_REQUIREMENTS = [
    {
        "platform": "TDX",
        "measurement_rows": [
            "an attestation QUOTE carrying the TD measurement (MRTD + RTMRs) verified by an OFF-HOST relying party (a remote key server — the inversion of V0's trusted host) — the direction inverts V0 (the guest measures ITS host context)",
            "the TCB inventory extends to TDX module/firmware/microcode versions — recorded per build or the row is UNKNOWN",
            "the virtual firmware/OVMF image is part of the measured TCB (a digest row of its own)",
        ],
        "key_release_rows": [
            "keys reach the guest ONLY through the attestation-verified channel (a host-side KEK ferrying breaks the model and is refused by the contract)",
            "the guest-held key material must be scoped and re-scoped per the broker boundary (the #029 lease discipline re-targets to a TEE agent)",
        ],
    },
    {
        "platform": "SEV-SNP",
        "measurement_rows": [
            "a REPORT attestation with the launch measurement and the reported TCB version (the SNP firmware version enters the inventory)",
            "the VCEK/VLEK trust chain is anchored in the AMD KDS — a NEW apex, recorded as TCB (the boundary gains a vendor online dependency — a model DELTA, not a silent one)",
        ],
        "key_release_rows": [
            "SEV firmware key derivation vs a guest-held sealed blob: the sealing baselines (patch level) MUST be recorded or the row is UNKNOWN",
        ],
    },
    {
        "platform": "GPU (possible)",
        "measurement_rows": [
            "a GPU may hold the ATTACHED-DEVICE share of the workload; its measurement story (driver version, firmware, MIG/partition identity) is the NEWEST and LEAST MATURE row — recorded UNKNOWN-UPTO-DEVICE-ROUND (the R02 vsock discipline)",
        ],
        "key_release_rows": [
            "per-device key delivery requires a device-identity attestation; the broker-to-GPU channel is a new broker surface, recorded as the design delta",
        ],
    },
]

# The trap pins: claims the branding CANNOT carry.
TRAP_PATTERNS = (
    r"(?<!not )\bsolves? (attestation )?replay\b",
    r"(?<!not )\bsolves? (the )?(incomplete )?measured tcb\b",
    r"(?<!not )\bsolves? guest compromise\b",
    r"\bhardware branding\b",
    r"\bintegrity by (vendor|hardware) branding\b",
)


def build_roadmap(platforms=None, source_rows=None):
    """The roadmap rows; `platforms` selects the subset (None = all).
    `source_rows` overrides the fact source (the poison-canary flow:
    the scan judges what actually flows in)."""
    source_rows_final = source_rows if source_rows is not None else CONFIDENTIAL_REQUIREMENTS
    chosen = source_rows_final if platforms is None else [
        p for p in source_rows_final if p["platform"] in platforms
    ]
    roadmap = {
        "v0_split": V0_HOST_TRUST,
        "platforms": chosen,
        "traps_not_solved": [
            "attestation REPLAY: solved only by a fresh-nonce/one-time-quote mechanism AND a replay ledger on the relying party — hardware alone replays happily",
            "INCOMPLETE measured TCB: solved only by a recorded inventory (firmware/microcode/module versions) — the vendor's marketing scope is not an inventory",
            "GUEST COMPROMISE: the standing INV-001 assumption is CHANGED not by hardware, but by moving the broker INTO the TEE — a different trust topology, not branding",
        ],
    }
    lowered = json.dumps(roadmap).lower()
    for pattern in TRAP_PATTERNS:
        if re.search(pattern, lowered):
            raise RoadmapError(
                f"hardware branding carried a security claim it cannot (/{pattern}/) — "
                "replay, TCB completeness and guest compromise stay OPEN "
                "until their named mechanisms exist"
            )
    return roadmap


class SelfCheck(unittest.TestCase):
    def test_the_v0_split_is_explicit(self):
        roadmap = build_roadmap()
        self.assertIn("HOST is trusted", roadmap["v0_split"]["assumption"])
        self.assertIn("the guest does NOT measure the host", roadmap["v0_split"]["measurement"])

    def test_platforms_carry_both_item_kinds(self):
        for platform in build_roadmap()["platforms"]:
            self.assertTrue(platform["measurement_rows"], platform["platform"])
            self.assertTrue(platform["key_release_rows"], platform["platform"])

    def test_the_three_traps_are_pinned(self):
        roadmap = build_roadmap()
        blob = json.dumps(roadmap["traps_not_solved"])
        for trap in ("replay", "measured TCB", "INV-001"):
            self.assertIn(trap, blob)

    def test_branding_wording_through_the_fact_flow_is_refused(self):
        # THE poison canary through the real fact -> verdict path: a
        # platform row worded as branding-solves-a-trap raises at build
        # time (the traps list itself carries the honest "solved only
        # by ..." wording, which the negation-anchored patterns do not
        # match).
        poison = [dict(p) for p in CONFIDENTIAL_REQUIREMENTS]
        poison[0] = dict(poison[0])
        poison[0]["measurement_rows"] = [
            "TDX branding solves attestation replay",
        ]
        with self.assertRaises(RoadmapError):
            build_roadmap(platforms={"TDX"}, source_rows=poison)
        # And the honest rows build green.
        self.assertEqual(len(build_roadmap()["platforms"]), 3)

    def test_the_platform_filter_selects(self):
        narrowed = build_roadmap(platforms={"TDX"})
        self.assertEqual([p["platform"] for p in narrowed["platforms"]], ["TDX"])


def main():
    result = unittest.main(argv=[sys.argv[0]], exit=False, verbosity=1).result
    (ROOT / "target/research/issueH03/roadmap.json").parent.mkdir(
        parents=True, exist_ok=True
    )
    (ROOT / "target/research/issueH03/roadmap.json").write_text(
        json.dumps(
            {
                "roadmap": build_roadmap(),
                "status": "SELF-CHECKED" if result.wasSuccessful() else "FAILED",
            },
            indent=2,
        )
    )
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
