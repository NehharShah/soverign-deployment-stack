# Documentation map

Start at the [repository README](../README.md). This page indexes the
rest. Nothing here states a runtime guarantee by itself: an architecture
or design document describes intended behavior, and only an evidence
document with its recorded status (ENFORCED, OBSERVED, DECLARED, DEGRADED,
UNKNOWN, UNSUPPORTED, FAILED) describes what was actually demonstrated on
a named commit.

## Orientation

- [ARCHITECTURE.md](../ARCHITECTURE.md): the normative design, component
  boundaries, and the authority contract. Design, not runtime proof.
- [THREAT_MODEL.md](../THREAT_MODEL.md): attacker assumptions, trust
  boundaries and TCB table, residual risks, terms and evidence rules.
- [SECURITY_INVARIANTS.md](../SECURITY_INVARIANTS.md): the 15 normative
  invariants, the evidence vocabulary, and the invariant-to-suite
  traceability table.
- [ADRs](adr/README.md): accepted decisions, alternatives considered, and
  experiment gates. Superseded by new ADRs rather than silently edited.

## Verification and evidence

- [verification.md](verification.md): the full test taxonomy with exact
  commands, per-category evidence meaning, and CI workflow behavior.
- [release-gates.md](release-gates.md): the 20 gate criteria for a first
  real release, each with recorded evidence and honest status.
- [evidence/](evidence/): per-work-item executed-fixture reports
  (for example [evidence/018.md](evidence/018.md), the post-RCE
  containment demonstration, or [evidence/085.md](evidence/085.md), the
  release-gate verification).
- [security/attack-matrix.md](security/attack-matrix.md): 20 attack
  classes mapped to the suites, guest-fixture counts and invariant IDs
  that cover them.

## Research

- [research/landscape.md](research/landscape.md): the collision and
  falsification review behind the research decision, with per-project
  comparisons and evidence gaps recorded.
- [research/bounding-the-weird-machine.md](research/bounding-the-weird-machine.md):
  research note on post-compromise authority, written in response to
  AI-driven exploit reliability; summarizes evidence 018 and the Breach
  Atlas gates without adding new claims.

## Integration and enterprise boundaries

- [enterprise/integrations.md](enterprise/integrations.md): how identity,
  secret, artifact, and deployment tooling attach without authority
  inflation.
- [enterprise/self-hosted.md](enterprise/self-hosted.md),
  [enterprise/airgapped-trust.md](enterprise/airgapped-trust.md),
  [enterprise/aws-byoc.md](enterprise/aws-byoc.md),
  [enterprise/oidc.md](enterprise/oidc.md),
  [enterprise/supply-chain.md](enterprise/supply-chain.md),
  [enterprise/ci-deployment.md](enterprise/ci-deployment.md): mode-by-mode
  architecture references.

## Release

- [release/adversarial-release-review.md](release/adversarial-release-review.md):
  the independent adversarial review record, its findings and dispositions.
- [release/first-public-release-notes.md](release/first-public-release-notes.md):
  draft notes for the first public release (a draft, not a published
  release).
- [release/oss-readiness.md](release/oss-readiness.md): the open-source
  readiness audit: findings, unresolved risks, blockers and remediations.
