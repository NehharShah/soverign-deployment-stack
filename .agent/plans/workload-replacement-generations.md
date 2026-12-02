# Atomic workload replacement plan

## Purpose

Issue #45 (area: runtime, risk: high, phase 4): replacing a workload
must discard scratch, revoke the old endpoint, allocate a new
generation under the same approved grant accounting, and leave no
survivor — the old connection, stale process and scratch payloads
cannot persist into the fresh instance. INV-001/002/005/008/009/010/
014. Blocker #44 closed.

## Context

`#18` proved the replacement mechanics inside the post-RCE containment
suite (close the instance stack, relaunch the same principal, scratch
discarded, old authority dead). `#44` pinned backing immutability
across lifecycles. `#45` makes replacement its own conformance suite
with the generation and grant-accounting properties as first-class.

## Decisions

- **Reuse the `#18` stack unchanged** (sinks, traps, attacker plumbing,
  bridges): the new suite subclasses it, so every probe is a real
  effect and the replacement mechanics are the ones already proven.
- **Replacement is the whole stack** (routing, control, endpoint,
  machine) closed in one atomic step: the old ingress address must
  refuse new connections, the old machine process must be dead by the
  requested SIGTERM (never survival, never another exit reason), the
  replacement boots on the **same principal and CID** with a fresh PID,
  and the generation must be reallocated (`generation_reallocated`).
- **Grant accounting parity is the fence, not wider or narrower:**
  before and after the replacement, the same approved fixture operation
  is permitted with exactly one sink effect, and the same variance set
  (method, path, payload size, resource) stays denied with zero
  effects on any sink. A message minted under the stale generation is
  denied after the replacement — including self-replays and
  cross-principal forgeries, and a raw bridge exchange too.
- **Scratch is empty for the new identity**: no staged library, no
  message staging, no RCE sentinel survives (probed through real guest
  execution); the neighbour workload is guarded throughout (its
  request counter and sinks untouched).
- Verdicts are host-side; the guest never self-certifies identity.

## Implementation Plan

1. `tests/kvm/issue_045.py`: `ReplacementTests(containment.
   ContainmentTests)` with three scenarios (replacement discards
   scratch and reallocates; neighbour continuity; stale-generation
   denials), 9 real guest lifetimes, report
   `target/kvm/issue045-report.json`.
2. Wire `justfile test-kvm` (with `unshare --net`, as `#18`), CI step,
   verification.md KVM row.
3. `docs/evidence/045.md` with executed counts/prerequisites.
4. Fresh high-risk review before closure.

## Verification

`sudo env SOVEREIGN_KVM_TEST_HOST=1 unshare --net python3
tests/kvm/issue_045.py` on the disposable KVM host (CI job `kvm`). Not
executable on this macOS workspace host — recorded honestly.

## Security Impact

Pins the replacement invariant: a fresh instance is genuinely fresh —
no endpoint, connection, process or payload of the old identity
survives, and the approved grant fence moves generation without
moving. OBSERVED on the KVM fixture when executed; production
UNKNOWN.

## Rollback

Remove `tests/kvm/issue_045.py`, CI/justfile/evidence/plan edits; the
`#18` fixtures are untouched.

## Progress

Implemented on `issue-45-workload-replacement-generations` (this
session): `tests/kvm/issue_045.py` (3 scenarios, 9 guest lifetimes),
CI/justfile/verification wiring, evidence.

## Outcome

Fresh review complete: two CRITICALs (retired-tuple assertions; missing
netns fixture) and all other findings resolved with rebinds, trace
retirement and gated accounting. Harness DECLARED/UNKNOWN pending its
KVM-host execution (CI job). Ready for merge at the verified head SHA.
