# Resource utilization plan

What the repository can actually use, stated against the current
implementation state (634 unit, 552 integration and 68 compile-fail gates;
the KVM leg now executing in CI on hosted runners since the repository went
public) and the recorded gaps (docs/release-gates.md rows 6-7).

## Need 1: sustained Linux x86_64 KVM capacity

- What exists: GitHub-hosted runners execute the KVM suites free of charge
  on public-repo standard runners (verified 2026-12-04, CI run 47428688983
  and the 049/044 findings).
- What is still missing: long-duration soak experiments (revocation races,
  restart amplification loops, multi-hundred-launch cohorts) exceed the
  15-minute per-job CI ceiling; a dedicated box or long-running VMs are
  needed for the DECLARED/UNKNOWN release-gate rows.
- Where it comes from: Civo/E2B/RunPod/AWS/Crunch-class credits for VMs or
  a bare-metal sponsorship (Hetzner outreach). Bound the ask: one
  cgroup-capable x86_64 instance with /dev/kvm, reproducible from
  scripts/kvm/prepare.py.
- Success criterion: release-gate rows 6 and 7 move from DECLARED/UNKNOWN
  to OBSERVED with a recorded report JSON and CI linkage.

## Need 2: confidential-computing hardware for H03

- The H03 roadmap (docs/evidence/H03.md) requires TEE-capable hardware to
  move from paper comparison to measured verification: AMD SEV-SNP,
  Intel TDX, NVIDIA confidential-GPU modes, and a live remote-attestation
  path the gateway can verify before running workloads.
- Where it comes from: mostly not credit programs: SEV-SNP-class nodes rarely
  appear in free tiers. Amazon AWS SEV-SNP instances under Activate credits
  are the one confirmed-free access path; Denvr/Crusoe/CoreWeave outreach
  is the second. Factor the ask on a sandboxed attestation experiment, not
  production capacity.
- Success criterion: one end-to-end confidential-launch measurement with
  host-verifiable remote attestation, recorded as evidence.

## Need 3: LLM-inference for agent-security research

- Compromised-workload attack generation, fuzz-seed corpora, broker-reply
  simulation, and the static analysis assistant (learn-derived candidates)
  all need bounded inference. Free CI inference (Codex/others) does not
  exist for reproducible measurements: recorded, versioned model calls do.
- Where it comes from: RunPod/Groq/Crusoe/Together/Z.ai-style credits;
  only programs that permit recording versions and publishing negative
  results apply. No guarantee of either: classified per-program.
- Success criterion: one recorded adversarial suite (fixed model version,
  fixed seeds, named denials) reproducible by a fresh checkout.

## Need 4: independent security review

- The repository's existing fresh-review discipline was executed by the
  maintainer's own models, not a third party. What lifts it: a funded
  external audit.
- Where it comes from: the Open Technology Fund Security Lab offers expert
  security audits to accepted projects (directory-class, verify in the
  applicant guidebook); NLnet milestones can budget review capacity.
- Success criterion: one external audit of the host-gateway
  enforcement path, published with approval or reasoned rejection.

## What the repo does NOT need (record to avoid debt-culture creep)

- SaaS analytics/observability (PostHog, Datadog, Mixpanel, Amplitude,
  Honeycomb...): the OTLP emission path already exists with its own policy.
- Corporate tooling (CRM, payroll, incorporation bundles): explicitly out
  of scope by constraint incl. the H-1B constraint.
- "AI code assistant" licenses (Devin/Copilot-type): the dev loop is
  already model-equipped.
