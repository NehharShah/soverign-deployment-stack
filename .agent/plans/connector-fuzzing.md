# Connector normalization and authentication fuzz targets plan

## Purpose

Issue #78 / work item **078**: ambiguous protocol inputs produce
upstream effects DIFFERENT from the approved operation — the
normalization/signing/role input adapters get the same seeded fuzz
treatment as 077 with an UPSTREAM-SIDE EFFECT ORACLE (the audit and
denial class, not raw output). INV-001/004/005/011/012/014.
Blockers #31/#34/#37 closed.

## Decisions

- `tests/issue_078.rs` reuses the 077 mutator (inlined, same seeded
  xorshift): targets `HttpAttempt::new` normalization (host/sni/target
  shapes, header-count bounds), `ConnectorSpec::new` drift checks
  (path/service/status), and `AwsSigningPlan::sign` with the attempt
  vectors (the upstream oracle = the audit Decision + DenyClass: a
  fuzz case may not produce an ALLOWED effect unless every guest-
  influenced dimension matches the approved plan exactly).
- The ORACLE invariant under fuzz: every case resolves to either a
  named denial (AuditDecision::Deny with a class) or an allowed
  outcome whose attempt byte-for-byte equals the approved dimension —
  any allowed+drifted combination fails the suite (that IS the
  authority-differential).
- No new dependency; the mutator is inlined into the test.

## Verification

`cargo test --locked --workspace --test issue_078 -- --nocapture`;
`just check`; `just deps`. Host-only.

## Security Impact

Ambiguity-tolerant normalization can't leak into upstream effects —
pinned by the oracle differential.

## Rollback

Remove the test file (no production change).
