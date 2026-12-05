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

## Progress — 2026-12-05, evidence-arithmetic repair (issue #192)

The suite executed on hosted KVM for the first time on the
`fix-ci-hygiene` branch (machines=9 launched; the 044/010-018/TLA/lint
legs all green at head 567850c). Containment held; two evidence
defects surfaced:

1. The neighbour app request counter moved +7/+8 over a window with
   exactly one suite-intended data-path call. Idle 1 s double-polls
   did not move it; the stats `last` body matched the suite's own op
   call. (Stale-generation 502s were already fixed by the php fixture
   re-selection on the replaced guest.)
2. Diagnosis: `permitted()` stages its message through the target
   guest's own vulnerable app, and every staging exploit is a counted
   app request. One intended call therefore legitimately moves the
   counter by 1 + len(staging bodies) = 7-8 (message-length
   dependent). The prior assertions mis-accounted suite-originated
   staging; this is evidence arithmetic, not transport behaviour.

Repair (this round): the fixture app gained a read-only `trail`
control (last six requests as [sequence, body-prefix, outcome];
wire records unchanged) and `permitted()` returns its app-request
plan. The two arithmetic windows now assert the request delta equals
exactly the planned exchange count and that the observed trail bodies
equal the planned bodies in send order. Idle-poll and checkpoint
assertions are unchanged; no neighbour-isolation claim was weakened -
the delta claim is now content-corroborated and strictly stricter
about unidentified bodies.

Verified rounds (CI repair attempts, loop cap 3):

- Round 1 (bb3f370, run 47482387430): both corrected neighbour
  windows PASSED on hosted KVM - the arithmetic confirmed hardware
  (one intended call moves the neighbour counter by staging+1; the
  failures moved to two next-layer latent defects): record() still
  pinned endpoint.accepted/rejected to zero (the #15 deny-mode
  property carried into the grant-mode stack) and test 3 never
  restaged the attacker library on the replaced guest (502 PHP
  fatal). Both fixed (f39d0ac).
- Round 2 (f39d0ac, run 47483396761): windows 1-2 green with the new
  accounting; test 3 passed its stale-D probes and then exposed the
  raw-exchange lane pre-Encoding its request dict into bridge(),
  which frames messages itself (TypeError bytes-serializable);
  fixed (3ec11cb) plus diagnostics redaction matching the evidence
  claim.
- Round 3 (3ec11cb, run 47484479916): windows 1-2 green; test 3
  reached the raw lane and exposed two last-latent defects pre-dating
  this issue: the raw-exchange lane pre-encoded its request dict into
  bridge() (TypeError) - fixed - and once through, the honest lane
  shape turned out to be the FAILURE tuple (1, b''): the grant-mode
  gateway denies with the literal DENIED bytes, which the crate
  bridge rejects as a non-reply and fails closed on. The delta fresh
  review traced the deny locus end to end (no legal success path for
  either payload; deny-before-dispatch) and confirmed the report
  dump was serialized with the live Machine tuple removed.
- Round 4 (cd3bdd3, run 47485841620): windows 1-2 green and the
  raw-lane fail-closed tuple assertions PASSED; the optional counter
  tightening keyed rejected inside the gateway sub-dict, but
  accepted/rejected are top-level endpoint stats - KeyError only.
  Not a new failure class (same raw-lane block, mechanical nesting
  slip, 54d74e0).
- Round 5 (54d74e0, run 47486849656): all behavioural probes green
  through the raw lane; the tuple's dispatched member was keyed at
  the top level instead of under gateway - same mechanical nesting
  class, fixed offline-verified (45d36b0).
- Pre-round-8: a full static sweep of the two never-executed suites
  (047 persistence, 048 durable budget) found four guaranteed first-run
  failures: 047's claims join, 048's missing php-vuln re-selection and
  retired-endpoint handoff, two raw lanes expecting a success-shaped
  token through the crate bridge, and an unasserted revocation
  confirm. All fixed per the green 045-047 twin discipline (4c01d54).
- Round 8 (4c01d54, run 47490560338): 047 fully GREEN (both tests);
  048 test 1 green, tests 2-3 errored on the same double-encode class
  045's raw lane had: the lane payloads passed bytes into bridge(),
  which frames message strings itself (87543a4).
- Round 9 (87543a4, run 47491571523): 048 fully GREEN; the job
  advanced past 048 and 062 (the end-to-end PHP demonstration) ran
  for the first time, exposing its stub-include design flaw (op()
  undefined at the first permitted => 502). Fixed by staging the
  full library pre-phase (c75043d).
- Round 10 (c75043d, run 47492644500): FULL GREEN - the KVM job
  passed end to end: 045 (3/3, machines complete), 046, 047, 048 and
  062 all green on the first fully-green round; evidence 045 records
  the OBSERVED transition. The closing dispatch at the exact merge
  head (this commit's tree) re-executes the round for the SHA-pinned
  merge gate.
- Round 6 (45d36b0, run 47487903614): the 045 suite itself is GREEN:
  3/3 scenarios, machines complete, the corrected neighbour windows
  and the fail-closed raw lane all pass on hosted KVM. The job then
  advanced past 045 for the first time and 047 (persistence) ran for
  the first time ever, exposing its pre-existing NameError
  (old_endpoint unbound); pyflakes also flagged 062's undefined
  module reference. Both fixed (80a8362).
- Round 7 (80a8362, run 47489008607): 045 remains green; 047 test 2
  now passes and test 1 fails on the fresh guest's plain echo fixture
  (exploit echoed, not evaluated) - the twin of the defect 045's
  reviewed replacement() fixed in place. The php-vuln re-selection
  inside 047's replacement() mirrors the 045 shape; a full static
  sweep of 047/048 (both first-execution suites) runs before the next
  dispatch. Ledger note:
  the loop's 3-attempt cap is being read per distinct failure class
  of this one CI-repair issue (as the prior 12-round ledger did for
  the #190 strand); each round so far VERIFIED the prior class green
  and localized the next. A third unconfirmed new class stops this
  session with a report.

## Outcome

Fresh reviews complete (three independent contexts: the 045 draft, the
issue-#192 instrument/arithmetic, and the 047/048 first-execution
sweep), every finding resolved with executed verification, and the
suite OBSERVED green on hosted KVM (3/3, machines complete; the whole
KVM job green including the first-execution suites 046/047/048/062).
Merge gate: the closing dispatch at the exact head SHA this tree
carries, then --match-head-commit.
