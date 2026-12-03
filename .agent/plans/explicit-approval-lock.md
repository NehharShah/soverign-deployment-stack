# Explicit human approval before locking candidate authority plan

## Purpose

Issue #61: inferred or edited policies need IMMUTABLE approval, so
post-review changes cannot silently become production authority.
Approval binds the reviewed authority diff/config/grant scope to an
immutable version; post-review mutation, hidden provider widening and
auto-approval are rejected. INV-001/005/014.

## Decisions

- `src/lock.rs`: `ReviewedAuthority` = the exact surface under review
  (config digest, provider allow-list, scoped authority claims,
  reviewed manifest digest). `Approval` = one human's explicit act
  binding THAT digest to an immutable version, with the reviewer
  identity carrying the explicit-approval weight.
- **Auto-approval is structurally inexpressible**: the reviewer
  identity refuses empty, "auto", "system", "ci", "publisher" and
  case variants (a machine cannot be the approver); the only
  constructor is the human act.
- **Post-review mutation denies** (`ReviewedDiffersFromApproval`):
  locking re-derives the reviewed digest; any change after the review
  — config, claims, providers — no longer matches the approval and
  refuses; the approval is never amended (immutable version).
- **Hidden provider widening denies** (`ProviderWideningDenied`): a
  locking authority naming a provider outside the reviewed allow-list
  refuses; the allow-list came from the review, not the lock request.
- **Immutable outcomes**: `LockedAuthority` is a fixed record (compile-
  fail gate on field access); its status is the constant
  APPROVED-LOCKED with an honest coverage label; nothing in this
  module grants runtime authority — admission (grant registry) stays
  upstream.
- CLI unchanged (library surface; the CLI approval ceremony arrives
  with the runtime wiring).

## Verification

`cargo test --locked --workspace --test issue_061 -- --nocapture`;
`just check`; `just deps`. Host-only.

## Security Impact

Post-review edits cannot silently become production authority:
identity is the reviewed digest, immutability is structural.
ENFORCED at the ledger; runtime stays upstream.

## Rollback

Remove `src/lock.rs`, tests, evidence, plan.
