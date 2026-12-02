# Authority revision diff plan

## Purpose

Issue #42 (area: verification, risk: high, phase 4): report the authority
changes **between two deployment-revision manifests** so a reviewer sees
newly granted operations, relaxed limits and changed provider mappings
before approval. INV-001/004/005/011/012/014. Blocker #41 closed (PR
#130).

## Context

`#19` manifests are the versions; `#26`/graph rules make comparisons
exact. The diff consumes two parsed `Manifest` revisions and emits a
change report where **nothing can hide as a no-op**: every added,
removed, changed or byte-equal capability is explicit, and every change
carries its own direction.

## Decisions

- **Compare by capability name, byte-exact.** Names are declaration
  handles (`#38`'s rule). A renamed capability appears as one Removed and
  one Added entry — no fuzzy rename matching is attempted (that would be
  a guess; a reviewer pairs them themselves).
- **Every change direction is per-delta and explicit:**
  - constraint value increase → `Widening` (relaxed limit); decrease →
    `Tightening`; a constraint withdrawn (present → absent) → `Widening`
    (absent means "no additional payload limits", per the `Capability`
    contract — wider than any finite limit); constraint newly added →
    `Tightening`;
  - any resource-field change (namespace/owner/name) → a `Retarget`
    delta with an **`Unordered`** direction: the upstream mapping is not
    comparable in the containment lattice, so it can never smuggle as a
    no-op and never gets to claim tightening or widening;
  - byte-equal everything → an explicit `Unchanged` entry (an honest
    difference of zero, stated, not a silent default).
- **Subject identity first.** The two revisions must declare the same
  workload; anything else refuses the whole comparison
  (`WorkloadIdentityMismatch`) rather than cross-comparing subjects.
- **No green vocabulary in the report** — counts (`visible_changes()`,
  per-direction counts) are the only summary; `visible_changes() == 0`
  is the exact meaning of "no change visible at this layer", never a
  pass/secure verdict (INV-014).
- Analysis only, no I/O; the diff grants nothing (INV-001/005, ADR-0004).

## Implementation Plan

1. `src/revisions.rs` (`#![forbid(unsafe_code)]`, no I/O, no deps):
   `RevisionDiff::between(&Manifest, &Manifest)` — workload check;
   per-capability classification `AuthorityChange::{Added, Removed,
   Modified, Unchanged}`; `ChangeDirection::{Widening, Tightening,
   Unordered}` with `label()`; `ConstraintChange` (kind, previous,
   current, direction); `Retarget` (field, previous, current); accessors
   and per-direction counts; compile-fail gate on direct construction.
2. `tests/issue_042.rs`: add/remove detection, relaxation/tightening
   pins in all four constraint directions (increase, decrease,
   withdrawn, newly added), retarget surface (each resource field, and
   combined), rename equality guard, unchanged pin, workload mismatch
   refusal, count semantics + green-vocabulary absence, determinism.
3. Wire `tests/issue_042` (justfile, verification.md), evidence, NEXT.
4. Fresh high-risk review before closure.

## Verification

`cargo test --locked --workspace --test issue_042 -- --nocapture`;
`just check`; `just deps`. Host-only; counts/prerequisites recorded in
`docs/evidence/042.md`.

## Security Impact

Makes revision review see every widening before approval — the exact
reviewer need in the issue: newly granted operations, relaxed limits
and provider mappings are surfaced with machine direction labels.
VERIFIED at fixture level; live deployment-estate usage UNKNOWN.

## Rollback

Remove `src/revisions.rs`, `tests/issue_042.rs`, evidence, plan,
wiring; no core or state changes.

## Progress

Implemented on `issue-42-authority-revision-diff` (this session):
`src/revisions.rs`, `tests/issue_042.rs` (8 tests after the fresh-review
fix), evidence, justfile/verification wiring (356/355 tests, 40
doctests). NEXT.md updated at PR time.

## Outcome

Fresh high-risk review completed (finding F1 HIGH resolved:
operation-change deltas first-class; 8/8 harness, gates green). Ready
for merge at the verified head SHA.
