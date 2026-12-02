# Artifact-to-instance binding plan

## Purpose

Issue #54 (area: build, risk: high, phase 4): launch only exact
verified digests tied to policy grants, record verification scope;
TOCTOU tag/layer substitution and build-controlled runtime grants
denied. INV-001/005/007/014. Blockers #51/#53/#24 closed.

## Decisions

- Three identities agree at bind time: (oci::Digest) verified digest,
  grant.artifact_digest, and the operator policy digest; mutable
  references structurally inexpressible.
- VerificationScope labels recorded verbatim (INV-014), unique names,
  bounded; empty scope refuses.
- Launch consumes exactly once (consumed markers); budget charged via
  Registry::spend under the live epoch; binding pins its epoch; a
  post-binding renewal denies until a fresh binding; a denied launch
  never consumes.

## Verification

`cargo test --locked --workspace --test issue_054`; `just check`;
`just deps`. Host-only.

## Security Impact

Closes the check-vs-execute TOCTOU window at the ledger layer. VERIFIED
at unit level; physical launch estate UNKNOWN.

## Rollback

Remove `src/binding.rs`, tests, wiring, evidence, plan.

## Progress

Implemented on `issue-54-artifact-instance-binding` (this session).

## Outcome

Fresh high-risk review complete: the recorded-vs-launch scope
substitution and the stovepiped test gate resolved (F76/F77); 5/5
tests, 401/400 integration. Ready for merge at the verified head SHA.

