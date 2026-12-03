# Terraform provider V0 plan

## Purpose

Issue #68 / work item **066**: familiar planning and drift management
WITHOUT an alternative approval or authority path. Plan/apply/
refresh/destroy go through the canonical API; state never contains
broker credentials; a plan cannot bypass independent approval or
silently broaden a grant. INV-001/005/006/007/011/012/014.
Blockers #58/#59 closed. Per the integrations P0 row: no grant from
state or plan alone; reject unapproved drift/change.

## Decisions

- `src/terraform.rs`: `PlannedChange` (the proposed target state,
  digest-bound via the #61-style content digest), `ApprovalDigest`
  (the INDEPENDENT approver's record), `AppliedState` (digests and
  ids ONLY — no credential field exists, compile-fail gate),
  `TerraformSurface` (plan/approve/apply/refresh/destroy) and
  `DriftReport`.
- **Plan cannot bypass independent approval**: `apply` requires the
  change digest to be recorded by `approve` FIRST; `ChangeNotApprovedDenied`
  otherwise. Any tuple change is a NEW digest → a fresh approval
  (the #61 rule: reviews are not amendable).
- **No silent broadening**: a plan's replica count and provider
  mapping are part of the change digest bounds; a plan presenting
  content over the approved grant's recorded ceiling shape denies via
  the digest mismatch (no plan field can commandeer the approval ledger,
  and no state field can mint one).
- **State carries credentials never**: the applied state records the
  change digest, admission ordinal and artifact/policy digests only.
- **Drift detection**: `refresh` compares the recorded digest against
  the current canonical digest; a mismatch is a named
  `DriftDetected` report (FAILED class in the record, not silently
  reapplied); the cure is a NEW plan + approval, never auto-converge.
- **Destroy is scoped**: only an approved destroy digest destroys the
  recorded change; everything else refuses.
- Honest DECLARED records; INV-015 (canonical-API client semantics;
  no vendor SDK).

## Verification

`cargo test --locked --workspace --test issue_066 -- --nocapture`;
`just check`; `just deps`. Host-only.

## Security Impact

Familiar IaC without an alternative authority path: the plan proposes,
the independent approval disposes; drift is named, never converged
silently; state is credential-free by construction.

## Rollback

Remove `src/terraform.rs`, tests, evidence, plan.
