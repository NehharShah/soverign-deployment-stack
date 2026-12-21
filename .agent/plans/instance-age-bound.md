# Bounded maximum instance age plan

## Purpose

Issue #46 (area: runtime, risk: high, phase 4): an optional lifetime
bound must be effective — guest clocks, scheduler retries and guest
restarts cannot evade it or reset the grant budget. INV-001/002/005/
008/009/010/014. Blocker #45 closed.

## Context

`#45` proved whole-stack replacement with grant-accounting parity;
`#46` adds the grant-scoped lifetime: the host clock — never the guest
clock — bounds how long a workload lives, and the budget ledger is
cumulative across generations.

## Decisions

- **The governor is host-only code** (`WorkloadAge`): origin and bound
  live in the harness (the host runtime's enforcement point); `age()`
  reads only the monotonic host clock; no guest-provided value enters
  the class. The suite asserts the age advances by the host monotonic
  delta after a guest clock-forgery attempt, never by the jump.
- **Age is grant-scoped, not instance-scoped.** Mid-life replacement
  (the scheduler's legitimate restart path) allocates a fresh
  generation but carries the workload origin and the cumulative effect
  ledger — a restart cannot reset the budget or wind the clock back.
- **At the bound**, `guard_launch` refuses every relaunch for the
  origin: three rapid scheduler retries all refuse, the cumulative
  effect ledger stays recorded, and a guest that halts itself cannot
  un-expire the workload (nothing guest-side can extend host-side age).
- Real in-guest clock-forgery attempts (`busybox date -s`) through the
  `#18` stack; outcomes recorded, never consulted. Verdicts host-side;
  the `#18` fixture stack is reused unchanged. Bound 20 s with a 5 s
  documented slack, both recorded in the report.

## Implementation Plan

1. `tests/kvm/issue_046.py`: `LifetimeTests(containment.
   ContainmentTests)` with two scenarios (host-epoch replacement within
   documented bounds; restarts cannot evade), 6 guest lifetimes, report
   `target/kvm/issue046-report.json`, private netns like `#18`/`#45`.
2. Wire `justfile test-kvm` and `test-security`, CI step,
   verification.md KVM + security rows.
3. `docs/evidence/046.md` with executed counts/prerequisites.
4. Fresh high-risk review before closure.

## Verification

`sudo env SOVEREIGN_KVM_TEST_HOST=1 unshare --net python3
tests/kvm/issue_046.py` on the disposable KVM host (CI job `kvm`). Not
executable on this macOS workspace host — recorded honestly.

## Security Impact

Pins the age-bound invariant: the lifetime and budget are host facts
that no guest clock, retry or restart can move. OBSERVED on the KVM
fixture when executed; production UNKNOWN.

## Rollback

Remove `tests/kvm/issue_046.py`, wiring, evidence, plan; the `#18`
fixtures are untouched.

## Progress

Implemented on `issue-46-maximum-instance-age` (this session):
harness + wiring + evidence.

## Outcome

Fresh review complete: one execution-fatal CRITICAL (%d on a random hex
generation string), one gate-fatal CRITICAL (RECORDS arithmetic) and one
fabrication CRITICAL resolved, plus the bound widened to 60s with the
availability control on the clock-forgery probe. Harness DECLARED/
UNKNOWN pending its KVM-host execution (CI job). Ready for merge at the
verified head SHA.
