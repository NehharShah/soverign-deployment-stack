# Outreach drafts (send nothing without maintainer approval)

Concise, technically specific, no promised outcomes beyond publication of
results. Each notes the target audience inside the provider.

## Hetzner (open-source relations or sponsorships team)

Subject: KVM research round on Sovereign (open-source security runtime)
Body: I maintain Sovereign, an Apache-2.0 open-source security research
project that builds its guest-composing a Firecracker-microVM by design and
verifies containment with live KVM suites (17+ suites, 60+ real guest
launches per full round; the repository recently went public and the
conformance now runs in CI). What we cannot do on runner time is the
long-cohort version of the suite (100+ launches, soak durations), and your
bare-metal price and the actual hard KVM capability are exactly the
reference point our record needs. Would a fixed-duration sponsored node for
the consolidated round interest you? Deliverables would be the recorded
gate table re-run, the public evidence documents (docs/release-gates.md
rows 6-7), and a per-round production-ready reference for
scripts/kvm/prepare.py. No endorsement is promised nor asked; whether the
results favor or embarrass the stack, they publish either way.

## Denvr / Crusoe / CoreWeave (research / alliances teams)

Body: I am working on confidential-computing verification for an open-source
Firecracker-class runtime (remote-attested boot, TEE-scoped state
discipline, gateway-verifiable attestation at launch). What we need is
one numeric, reproducible TEE/CVM or confidential-GPU experiment round with
published evidence, not production capacity. If a research/credits track
exists for open-source security projects, I would like to scope a single
committed deliverable (the attested launch measurement with named bounds in
docs/evidence/H03.md) against it.

## E2B / Daytona (partnerships)

Body: Our public repository executes a direct comparison series between the
agent-sandbox runtimes (yours) and our documented Firecracker boundary on
credential blast radius, egress policy, and workspace-identity trust, with
both-audience evidence published either way and the attack fixtures that
already pass on our suites. A short co-review conversation would surface
whether sandbox runtime claims in our docs match their behavior on
your runtime.

## NLnet (before any submission)

Confirm the submit URL and whether the privacy/security programme section
is still the right lens for considered effort (this repository's user angle
is isolated abused-agent workload hosting, not browser privacy). One clarifying
letter only; no application letter before the maintainer owning the
decision approves both the submission and the H-1B flag.
