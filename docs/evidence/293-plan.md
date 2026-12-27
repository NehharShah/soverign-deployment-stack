# Issue #293 ExecPlan: multi-node grant ownership and effect-budget accounting

Signed-off lane: `issue-293-multi-node-grant-ownership` from main@58a43f3.

## The issue is a design issue

Scope: an ADR and a bounded executable model for grant ownership,
epoch fencing, durable reservations, idempotency, revocation and
failover across nodes - resolving the ARCHITECTURE.md V0 clause
("cross-node grant reuse is denied until coordinated budget ownership
is designed") WITHOUT mandating a consensus service and WITHOUT
removing the single-node path. The #49/#260 lifecycle model
(`tests/research/tla/GrantLifecycle.tla`) is the base to extend.

## The ladder

1. WORK ITEM A - the ADR: `docs/adr/0007-multi-node-grant-ownership.md`.
2. WORK ITEM B - the bounded model:
   `tests/research/tla/GrantOwnership.tla` + two cfgs, run by TLC in
   CI (both variants extended into `scripts/research/run_tla.py`).
3. WORK ITEM C - the offline exhaustive mirror (the dev host has no
   java): `tests/research/test_grant_ownership_model.py`, picked up by
   the CI `t-model` job's unittest step.
4. WORK ITEM D - the disclosures: `docs/evidence/293.md` (bounds,
   counterexample trace, failure assumptions, UNKNOWN list, the honest
   statement that bounded model checking is not a universal proof).
5. WORK ITEM E - the Rust conformance prototype: WITHHELD on purpose;
   the ADR justifies withholding and cross-node reuse stays DENIED at
   the runtime (the issue's own final criterion).

## Open design decisions (resolved)

- D1: consensus service REJECTED at this scale (the ownership record
  is a single durable plane; its loss fails closed). Operator-
  supervised transfer only.
- D2: the fence is the load-bearing safety mechanism - proven by the
  weakened variant's 3-step double-spend counterexample, kept as
  evidence.
- D3: in-flight effects at failover are DROPPED (safety for
  availability), documented as the explicit trade.
- D4: single monotonic tick = bounded synchronized-time assumption,
  disclosed; physical skew is UNKNOWN and out of the model.

## Journal

- 2026-12-27: Model authored and the mirror brought up. The MIRROR
  found two real model defects during bring-up (each fixed in both the
  module and the mirror): (1) `Heal` resurrected a revoked grant
  (epoch 0 healed back onto a retired epoch - the no-resurrection
  discipline now explicitly gates recovery on epoch > 0); (2)
  `Transfer` had no live-grant guard, so a transfer of a revoked grant
  advanced epoch 0 back to 1 (resurrection via the transfer path).
  FencedStale needed lease epoch-stamps: an owner that transfer-receives
  may still hold its own pre-transfer lease from an older epoch, which
  is safe (counted in the accounting identity) but not a current-epoch
  admission. Final mirror state: 5/5 tests - strong invariants hold
  exhaustively; weakened variant yields the minimal 3-step
  `Reserve/Transfer/Reserve` double-spend counterexample preserved
  under target/research/issue293/.
- Remaining: fresh cold review, CI on the PR, merge, main CI.
- 2026-12-27 (review round): the fresh cold review returned
  DO-NOT-SHIP with 1 CRITICAL + 1 HIGH on the cfg files (the cfgs
  referenced an invariant the module does not define as a state
  predicate - idempotency is structural - and the weakened cfg's
  BUDGET_TOTAL=2 was wrong: at 2 the STRONG model violates the
  identity, so the fence-attribution claim disintegrated; both cfgs
  now carry the mirror's exact constants and the four real state
  invariants). Its MEDIUM (enumeration depth truncation on the weak
  variant) is fixed by fixed-point enumeration with an explicit
  saturation cap; its LOW moved settle-once to a structural check
  with its own test. Mirror now 6/6.
