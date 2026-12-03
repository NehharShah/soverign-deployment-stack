# Build orchestration over the OCI pipeline plan

## Purpose

Issue #57 (area: cli, risk: high, phase 4): build through existing
tooling while preserving artifact evidence — digest/SBOM/provenance
links retained on the output artifact; build scripts cannot grant
runtime authority or inject builder credentials into the output.
INV-001/005/014. Blockers #54/#55 closed.

## Decisions

- `src/buildorch.rs` (no new dependencies): a pure authority-free
  orchestration layer over the evidence modules — it never executes a
  process, never contacts a network, and never holds a key. BuildKit
  execution itself is external; this module owns the DECLARED/ENFORCED
  record and the link-retention contract.
- `BuildScript::script(...)` = the validated build spec: pinned base
  image (oci::Digest — mutable tags structurally inexpressible),
  pinned input material (name, Digest) pairs, bounded printable-ASCII
  command, and secrets-by-reference ONLY (`vault://` refs; literal
  credential values refuse, so stdout/injection is not the only
  barrier — the credential never exists in the spec at all).
- `BuildOrchestrator` carries a build to completion as evidence
  stages: output digest, SBOM link (via sbom::ScanRecord), provenance
  link (builder identity + material digests). Every link MUST name the
  same artifact digest as the record — cross-artifact laundering
  refuses at link time (DigestMismatch).
- `BuildRecord` is evidence, never authority: no surface produces a
  grant, token or lease; the record cannot carry the builder
  credential (it was refused at spec time, not redacted after).
- CLI unchanged this issue: BuildKit execution is external tooling;
  the CLI does not fabricate a run it cannot execute. The library
  surface is the deliverable.

## Verification

`cargo test --locked --workspace --test issue_057 -- --nocapture`;
`just check`; `just deps`. Host-only.

## Security Impact

Artifact identity travelling with its SBOM/provenance links, one
digest, non-launderable. DECLARED at record level; the crptographic
verification remains upstream (cosign/provenance modules).

## Rollback

Remove `src/buildorch.rs`, CLI wiring, tests, evidence, plan.
