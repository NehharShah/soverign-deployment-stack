# First public release (draft notes)

DRAFT. Publishing a release is an explicit maintainer action gated on the
blockers in [oss-readiness.md](oss-readiness.md), and these notes are the
starting material for that action, not a release label.

## Status statement

Sovereign 0.x is research software for studying host-enforced external
authority: workloads are assumed compromised, and the security boundary
of interest is the set of outside operations a compromised workload can
still perform. It is not production isolation software. Claims carry an
explicit evidence status (ENFORCED, OBSERVED, DECLARED, DEGRADED,
UNKNOWN), recorded per invariant in SECURITY_INVARIANTS.md and per gate
in docs/release-gates.md. Do not run anything that depends on this
software defending real secrets or real systems.

## What the release contains

- The trusted Rust core (`#![forbid(unsafe_code)]`): authority and
  evidence types, normalized authority graph with the subset-verified
  compiler, revision diffs, deployment-grant budget ledger, fail-closed
  decision adapter, credential lease and injection boundaries, connector
  semantics for HTTP, S3 and PostgreSQL, identity mapping (SPIFFE-style,
  OIDC web-identity federation), OCI digest-only ingestion with cosign
  and SLSA-provenance verification policies, SBOM association,
  single-node deploy gate, lifecycle replacement, and the human and JSON
  authority-report renderers.
- A bootstrap CLI (`sovereign init`, `sovereign dev`, `sovereign learn`)
  demonstrating the candidate-policy, degraded-dev-isolation, and
  observed-usage workflows with their honest refusal semantics.
- Firecracker/KVM fixtures for launch, bounded vsock transport, guest
  image lifecycle, post-RCE containment, immutable root, workload
  replacement, and revocation experiments, runnable on a disposable
  Linux x86_64 KVM host.
- Research artifacts: the landscape review, both bounded formal-model
  spikes (TLA+ grant lifecycle; Kani feasibility on one fragment), and
  the full per-item executed-fixture evidence record.
- The complete documentation set: architecture, threat model, 15
  invariants with traceability, attack matrix, verification taxonomy,
  release-gate table, ADRs, and per-work-item evidence.

## Known limitations

Named honestly rather than smoothed over; see THREAT_MODEL.md and
docs/release-gates.md for the full record.

- No production deployment path: the CLI implements the bootstrap
  workflow only; deployment and policy approval exist as library
  semantics and pinned tests, not as commands.
- The consolidated KVM verification round has not executed since the
  latest refactor, and CI-verified KVM comparisons are pending a policy
  decision about compute; until then the KVM rows of the gate table
  replay from the recorded runs and their historical commits.
- The trusted host gateway is a single component, meaning a compromise
  there exposes the union of credential authorities it holds. A
  per-instance least-privilege credential-worker split is the planned
  mitigation and is not implemented.
- Single node only. Cross-node grant reuse is denied by construction
  rather than coordinated: budget ownership across nodes has no design.
- Confidential computing against the host operator is out of scope for
  the entire 0.x line, as is formal verification beyond the two bounded
  artifacts.

## Upgrading

Not applicable for a first release. Start from the README and
CONTRIBUTING.md.
