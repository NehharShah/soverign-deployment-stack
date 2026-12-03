# Independent adversarial release review plan

## Purpose

Issue #83 / work item **082**: a FRESH independent adversarial review
must challenge the security assumptions and the test evidence of the
release-critical milestone artifacts before unresolved defects reach a
release — reviewer attempts bypasses; every finding carries severity,
evidence and disposition; an unresolved HIGH/CRITICAL blocks closure.
INV-001/004/005/011/012/014. Blockers #76/#81/#82 all closed.

## Scope (the milestone artifacts)

- The recent merged surfaces: the #077-#080 fuzz/property/spike suites,
  the #163-#171-era evidence, and the #172/#173 additions (supply-chain
  pins; the attack-matrix aggregator and its three matrix corrections).
- The claims chain: docs/verification.md, THREAT_MODEL.md,
  SECURITY_INVARIANTS.md vs the accumulated docs/evidence/*.

## Decisions

- Two INDEPENDENT fresh reviewer contexts, no implementation reasoning
  shared: (1) the evidence auditor — adversarially audits the declared-
  vs-enforced chain and re-executes representative acceptance commands
  against the claims; (2) the bypass hunter — attacks the newest merged
  enforcement surfaces' actual code for vacuous checks and bypass
  shapes. Their findings are merged by ID with severity/evidence/
  disposition.
- `docs/release/adversarial-release-review.md` records the review:
  reviewers' mandates, every finding (severity/evidence/disposition),
  and the closure gate statement.
- `tests/issue_082.rs` pins: the review document exists at the agreed
  path; every recorded finding carries severity AND disposition;
  no finding is left unresolved at HIGH/CRITICAL severity; the
  doc's classification table is honest (INV-014 vocabulary). The
  harness requires the review not to be deletable or neuterable.
- `docs/evidence/082.md` records executed counts and prerequisites.

## Verification

The reviewer commands (host-runnable): `cargo test --locked
--workspace --test issue_082`; spot re-executions performed by the
reviewers themselves; `just check`, `just deps`. No KVM: the review's
verdict on hardware-scoped claims stays within the recorded DECLARED/
UNKNOWN classifications.

## Rollback

Remove the review document, its pins and evidence.
