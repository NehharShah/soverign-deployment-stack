# Sovereign dev — explicit isolation downgrade plan

## Purpose

Issue #56 (area: cli, risk: high, phase 4): policy development without
KVM under an explicitly DEGRADED local adapter; concrete isolation
differences displayed; no fallback from production failure; bypass
evidence stays DEGRADED. INV-001/005/014. Blockers #55/#43 closed.

## Decisions

- Status = constant DEGRADED; five concrete production-vs-dev
  difference columns printed per run; equivalence vocabulary absent by
  construction (pinned).
- FallbackDenied: production failure never rescues into the dev
  adapter; explicit request only (DevRequest::explicit, compile-fail
  gate).
- Observations = bounded work claims; never isolation claims.
- CLI `sovereign dev` prints the record; tests/cli.rs product loop
  updated.

## Verification

`cargo test --locked --workspace --test issue_056`; `just check`;
`just deps`. Host-only.

## Security Impact

Policy iteration without KVM with explicit degradation; equivalence
structurally impossible. VERIFIED at unit level.

## Rollback

Remove `src/devprofile.rs`, CLI wiring, tests, evidence, plan.

## Progress

Implemented on `issue-56-dev-isolation-adapter` (this session).

## Outcome

Fresh high-risk review required before merge.
