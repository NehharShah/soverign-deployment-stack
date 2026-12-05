# TLA+ lifecycle/revocation model plan

## Purpose

Issue #49 (type: research, risk: high, phase 4): a conditional TLA+
model of the `#48` lifecycle with a decision note — model only
justified concurrency, preserve the counterexample and bounds, and
never claim beyond them. INV-001/004/005/011/012/014. Blocker #48
closed.

## Decisions

- **Model surface:** one host registry; actions mirror the `#48`
  registry methods; four invariants (BudgetBounds, EpochNew,
  CountMatchesSettled, NoResurrect).
- **Weakened variant = the reviewed `#48` defect** (renewal on a
  revoked grant with epoch rewind and ledger zeroing); it MUST
  counterexample into the preserved trace.
- **Two execution vehicles:** TLC (CI job `t-model`, pinned
  tla2tools + Java) and an offline Python exhaustive mirror (locally
  executable, deterministic, preserves the same counterexample).
- All bounds recorded (`BUDGET_TOTAL=2, TOKENS={t1,t2}, LEASE_TTL=2,
  MAX_TICK=4, MAX_RENEWALS=1`); no claim beyond them.

## Verification

`python3 -m unittest tests.research.test_grant_lifecycle_model`
(executed here); `python3 scripts/research/run_tla.py` (CI, pinned TLC

- Java); `./scripts/check.sh` — green.

## Security Impact

A checked formalization of the revocation/ledger rules: the strong
model shows no bounded counterexample exists; the weakened variant
reproducibly produces the exact ledger-erasure counterexample the
fresh review of `#48` found in prose.

## Rollback

Remove the model directory, scripts, CI job, verification row,
evidence, plan; no host-crate changes.

## Progress

Implemented on `issue-49-tla-lifecycle-model` (this session): model+
cfgs, offline mirror (2 tests, counterexample preserved), TLC runner

- pinned prepare, CI job `t-model`, verification row, evidence.

## Outcome

Offline mirror VERIFIED locally; TLC runs DECLARED/UNKNOWN pending the
CI `t-model` job. Fresh high-risk review required before merge.
