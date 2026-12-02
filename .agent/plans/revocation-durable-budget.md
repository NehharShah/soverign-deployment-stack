# Revocation and durable grant-budget semantics plan

## Purpose

Issue #48 (type: implementation, risk: **critical**, phase 4):
admission, accounting and revocation share explicit rules, so
concurrent requests, retries and replacements cannot exceed grants.
INV-001/002/005/006/007/008/009/010/011/012/014. Blockers #47 and #25
are closed.

## Context

`#24`'s grant registry already carries epochs, per-replica
reservations, durable counters that never reset on replacement, and
revocation. `#48` adds the operation layer — linearized reservations,
idempotent retries, leases with fail-closed expiry, in-flight commits —
and the KVM suite ties revocation/replay/budget convergence to real
effects.

## Decisions

- **The numeric semantics live in the host crate** (`src/grant.rs`):
  the durable ledger is registry-owned, so nothing a guest or a lost
  replica counters does can reset it.
- **`reserve`/`commit`/`expire_leases` with operation tokens:**
  - a token's first `reserve` costs budget and holds a lease; the same
    token re-presented (reserve or commit) is idempotent Retry, forever
    — duplicate retry effects cannot double-count;
  - `commit` within the lease settles into durable spend; a commit past
    the lease fails closed (`LeaseExpired`) and its marker never
    re-borrows the slot; `expire_leases` releases expired slots;
  - revocation kills every live lease; the committed-before-revocation
    effects stay counted in `spent`, everything after denies
    (`GrantRevoked`); renewal starts the only fresh budget;
  - stale epochs and foreign nodes deny (V0 cross-node reuse denied).
- **The KVM suite ties semantics to real effects** (three scenarios:
  concurrent revocation with a streaming thread; replica/restart
  replay with cumulative ledger; V0/duplicate-retry denials), reusing
  the `#18` stack unchanged. The numeric rules stay in the Rust layer —
  recorded in the report scope.

## Implementation Plan

1. `src/grant.rs`: `OperationToken`, `SpendOutcome`, lease layer on the
   registry, `LeaseExpired`, compile-fail gate.
2. `tests/issue_048.rs` (7 tests) + `tests/kvm/issue_048.py`
   (3 scenarios, 8 guest lifetimes, report `issue048-report.json`).
3. Wire justfile (test-integration, test-kvm, test-security), CI step,
   verification rows.
4. `docs/evidence/048.md`; fresh critical review before closure.

## Verification

`cargo test --locked --workspace --test issue_048` +
`sudo env SOVEREIGN_KVM_TEST_HOST=1 unshare --net python3
tests/kvm/issue_048.py` (KVM host/CI). Not executable here — recorded
honestly.

## Security Impact

Completes the admission/accounting/revocation rule set on the durable
ledger: concurrent requests, retries, restarts and revocation
interleave without exceeding grants. VERIFIED at unit level (host
crate) + OBSERVED at fixture level when CI runs.

## Rollback

Remove the lease layer, tests, KVM harness, wiring, evidence, plan.
The `#24` ceiling paths are untouched.

## Progress

Implemented on `issue-48-revocation-durable-budget` (this session):
Rust semantics + tests, KVM harness, wiring, evidence.

## Outcome

Fresh critical review complete: the HIGH revocation-is-terminal fix
(renew-after-revoke refused; monotonic epoch) + the sweeper tombstone
alignment and hygiene items resolved; 8/8 host-crate tests. Harness
DECLARED/UNKNOWN pending its KVM-host execution (CI job). Ready for
merge at the verified head SHA.

