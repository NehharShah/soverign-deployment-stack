# Cosign verification integration plan

## Purpose

Issue #52 (area: build, risk: high, phase 4): enforce the configured
signer/issuer/identity/digest and offline/freshness policy over cosign
verification claims — wrong signer, wrong artifact, expired evidence
or missing signature deny. INV-001/005/007/014. Blocker #50 closed.

## Decisions

- Existing-tooling boundary: cosign verifies cryptographically; this
  module is the strict policy evaluator over its JSON statements (real
  claim shape: critical.identity object with docker-reference,
  critical.issuer string, critical.image.docker-manifest-digest).
- Whole-set denial; absence denies; strict claims (shared parser);
  freshness inclusive-bound with future-stamp denial; offline mode
  records UNKNOWN staleness honestly.
- Compile-fail gate on an anonymous/empty-signer policy.

## Verification

`cargo test --locked --workspace --test issue_052 -- --nocapture`;
`just check`; `just deps`. Host-only.

## Security Impact

A signature from the wrong identity or for another artifact cannot
satisfy admission: every clause of the issue's deny-matrix is a named
class pinned by tests. VERIFIED at unit level.

## Rollback

Remove `src/cosign.rs`, tests, wiring, evidence, plan.

## Progress

Implemented on `issue-52-cosign-verification` (this session).

## Outcome

Fresh high-risk review complete: the HIGH shape-fidelity finding
resolved by consuming the REAL payload.SimpleContainerImage shape with
explicit trusted-adapter issuer/timestamp inputs; per-document
multi-statement evaluation fixed; 7/7 tests. Ready for merge at the
verified head SHA.
