# Deployment grant binding plan

## Purpose

Implement issue #24 (M2 — Declarative Authority) from main `5d6fad3` after PR #110
merged: approved, immutable **deployment grants** — the independently accepted ceiling
that binds an instance to artifact, policy/entity schema, adapter/provider/account and
credential-reference mapping, permitted node, replica ceiling and durable cumulative
budgets, atomically (ADR-0004's approval-scope tuple). Invariants: INV-001 (the
scheduler and guest are untrusted), INV-004 (the grant is the explicit authority
ceiling), INV-005 (fail closed: budget loss, stale epochs and retargeting deny),
INV-006 (an ordinary controller cannot broaden a grant), INV-007 (a build artifact
grants nothing), INV-011/012 (the tuple binds atomically; no field can be remapped
while retaining the grant), INV-014 (states recorded honestly).

## Context

Blockers #22 and #23 are closed: `src/compile.rs` produces the policy+schema artifact
digests, and `src/identity.rs` binds instances to host facts and monotonic generations.
ARCHITECTURE's obligation: "A cloned/restarted VM does not receive a fresh budget:
reservations/counters persist at deployment-grant scope, fail closed on loss, and must
cover retries and concurrent admissions. Cross-node reuse is rejected in V0." The
issue text warns that #048 expands concurrency/retry/revocation but is not a deferral:
this issue must establish **durable grant accounting sufficient for its
clone/replacement acceptance cases**.

## Decisions

- **The grant is the approved tuple, bound atomically:** `DeploymentGrant` carries
  grant id (opaque), artifact digest, policy digest (the #22 compiler output), entity
  schema digest, adapter identity/version, provider account id, credential reference,
  permitted node identity, replica ceiling (non-zero), and a durable cumulative
  operation budget (non-zero) with a spent counter. All fields are private; the only
  constructor validates everything and every field is immutable afterwards (INV-011).
  No partial updates exist: a changed tuple is a NEW grant with a NEW id, not a
  mutation (INV-006).
- **Instances bind to grants, grants to workloads:** the grant registry
  (`GrantRegistry`) admits instances (by their #23 instance record's principal +
  digests) against a grant. Admission checks the artifact and policy digests match
  EXACTLY, the node matches, the replica ceiling is not exceeded by live bindings, and
  the budget is not exhausted. The approved tuple binds atomically: retargeting the
  account or credential reference on an existing grant has no API — the attempted
  mutation is modelled as requesting a new grant from the ordinary controller path,
  which is denied because ordinary deployment approval cannot re-approve ceilings
  (INV-006/012). The test asserts the denial.
- **Durable budget accounting:** the grant carries `budget_total`, `budget_reserved`
  and `budget_spent`. Instance admission reserves capacity against the replica
  ceiling and reserves budget atomically; the accounting must be **durable across
  instance replacement and clone attempts**: replacing an instance releases the old
  reservation only when the new admission re-reserves under the SAME grant, and a
  cloned instance (a second admission attempt reusing the same instance identity or
  facts) never resets counters. In-memory here; the persistence seam is the ledger
  type, and evidence records that durable storage is the control-plane issue's wiring.
- **Stale epochs deny:** each grant carries a monotonically increasing epoch; a
  budget-consuming operation presents the epoch it was admitted under, and a
  superseded epoch denies. Replacement does not bump the budget (the same totals
  continue), but revocation/renewal DOES start a new budget epoch with fresh totals —
  only through the explicit renewal path, never through replacement.
- **Clone/replacement acceptance cases (from the issue):** cloning the approved
  instance (same facts, second admission) denies when the replica ceiling is
  exhausted; replacement does not reset `budget_reserved`/`budget_spent`; presenting a
  stale epoch after renewal denies; retargeting the account or credential reference
  under an unchanged grant id denies (no API path + explicit denial); cross-node
  admission denies (V0: grants are bound to one node).
- **No runtime authority:** nothing here dials a provider or grants an operation at
  runtime; the grant registry is declaration/admission machinery the gateway will
  consult. INV-007 is documented: the artifact digest binds bytes, it does not make
  the artifact trusted.

## Trusted and untrusted inputs

Untrusted: everything the scheduler/guest presents — instance claims, digests,
epochs. Trusted: the grant (constructed through the approval path) and the #23
instance record the host derived from kernel facts.

## Progress

Branched `issue-24-deployment-grants` from `origin/main` at `5d6fad3`. Read the issue,
ADR-0004, ARCHITECTURE's approval-scope obligations, `src/compile.rs` (digests) and
`src/identity.rs` (instance records). Implemented `src/grant.rs` (validated requests,
private grants, the approve/admit/replace/renew/revoke/spend/retarget lifecycle,
proportional reservations, structured denials, compile-fail doctests) and the 13-test
suite `tests/issue_024.rs`; wired `just test-integration`, verification counts (91/90
integration; 19 doctests) and `docs/evidence/024.md`. Local: required command 13/13,
`just check` green, `just deps` green.

## Discoveries

The proportional reservation (budget ÷ ceiling) is the minimal accounting that lets
concurrent admissions share the durable budget while exhaustion fails closed; the first
draft's flat 1000-unit reservation starved the second replica of any budget, caught by
the clone test. Replacement is designed as a pure carry-over: the only fields that
change are none — the epoch, totals, reservations and spent counters all persist,
and the `replace_binding` path exists to prove that, not to reset it. The `retarget` API
is deliberately a function that always returns `TupleImmutable`: it is the executable
substitution probe, not a mutating API — the denial is the tested behavior.

## Implementation Plan

1. `src/grant.rs`: `DeploymentGrant` (private fields, validated constructor),
   `GrantRequest` (the ordinary-controller path), `GrantRegistry` with
   `approve` (the ceiling path), `admit_instance` (atomic digest/node/ceiling/budget
   checks + reservation), `replace_binding`, `renew` (new epoch + fresh budgets),
   `revoke`, `spend` (epoch-checked budget consumption), structured `GrantError`,
   compile-fail doctests; wire into `lib.rs`.
2. `tests/issue_024.rs`: the acceptance corpus — atomic binding (every tuple field
   participates in equality/admission); digest mismatch, wrong node, ceiling
   exhaustion, budget exhaustion denied; clone denied; replacement preserves
   accounting; retarget attempts denied with the substitution reason; stale epoch
   denied after renewal; renewal resets budgets only through the explicit path;
   cross-node denied; validation without repair; denial reasons; determinism.
3. Wire `--test issue_024` into `just test-integration`; verification counts;
   `docs/evidence/024.md`; `NEXT.md`.

## Verification

`just check`, `just deps`, and the required command
`cargo test --locked --workspace --test issue_024 -- --nocapture` — host-only Rust, no
KVM, hardware or network claimed. Any admission over ceiling or budget, any
accounting reset through replacement, or any retarget acceptance is FAILED, never a
warning.

## Security Impact

The grant is the ceiling the whole authority model hangs from: policy bytes alone do
not constrain remapping (the issue's "why"). A flaw here lets an ordinary controller
or a cloned instance reset durable budgets or retarget credentials. The registry is
declaration/admission machinery; runtime enforcement is the gateway's later work and
its acceptance criteria must include consulting these counters.

## Rollback

Pure in-memory data structures; reverting the commit removes the grant registry. No
persistent state, sockets or guests. The durability seam is the ledger type the
control-plane issue will persist.

## Outcome

Implemented and executed locally (13/13 on the required command; `just check` and
`just deps` green). PR pending until checks pass; keep issue #24 open until user review
and squash merge. The grant is declaration/admission machinery; runtime enforcement is
the gateway's later work.
