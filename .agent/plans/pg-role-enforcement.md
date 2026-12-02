# PostgreSQL effective-role enforcement plan

## Purpose

Issue #36 (M3 — verification; risk: critical, phase: 3): verify the
**effective** role permissions of the upstream PostgreSQL service against
the declared envelope — schema/table/function/ownership/RLS privileges —
and demonstrate an allowed transaction inside that envelope; every
escalation shape outside it (DROP, COPY, SECURITY DEFINER, role switch,
extension, ownership) refuses. INV-001/003/005/010/012/013/014; ADR-0001,
ADR-0004.

## Context

Dependency #35 closed (PR #124). #35 produced the protocol gate; this
issue adds the *authorization* layer that answers "what can the role
actually do upstream?" — the ARCHITECTURE requirement that "role names do
not reveal ownership, function or extension privileges". Host-only Rust,
no trusted-core change beyond the new module; identical series discipline
(#31–#35): bounded scanning, exact-literal matching, named refusal
classes, real fixtures where I/O belongs.

## Decisions

- **Two layers, honestly labeled:**
  1. **Inventory verification (the issue's core):** the host collects an
     `EffectivePrivileges` inventory from the upstream service (in a real
     deployment: `pg_roles`/`pg_tables`/`information_schema.routines`/
     `relrowsecurity` catalog probes; in this fixture: recorded catalog
     rows). The gate requires the effective set to be a **subset** of the
     declared `PgRoleEnvelope` — anything outside (extra readable/writable
     tables, undeclared functions, a superuser flag, undeclared role
     memberships, disabled RLS on a table the envelope requires RLS for,
     `SECURITY DEFINER` functions, object ownership) refuses construction
     with a named over-privilege class. The gate cannot exist for an
     over-privileged role (INV-005/012).
  2. **Statement pre-flight (defense in depth):** a bounded token scan
     classifies each statement before it could be relayed: transaction
     control (`BEGIN`/`COMMIT`/`ROLLBACK`) is permitted; `SELECT`/`INSERT`
     /`UPDATE` must name exactly one approved relation; multi-statement
     strings refuse; `DROP`, `COPY`, `GRANT`/`REVOKE`, `CREATE`
     (`EXTENSION` named separately), `ALTER` (ownership escalation),
     `SET ROLE`/`SET SESSION AUTHORIZATION`, and calls to functions
     outside the declared executable set all refuse with named classes.
     Honest scoping (ADR consistency): ARCHITECTURE forbids *claiming
     row/table containment by SQL parsing* — this scan is keyword+identifier
     classification for the declared envelope only; the real upstream
     enforcement is the role itself, and the provenance of enforcement is
     reported (INV-012/014).
- **Case discipline:** keywords match case-insensitively (SQL), identifier
  matching is byte-exact (declared tables/functions are byte-literal) —
  no normalization.
- **No new dependencies**; `src/pgrole.rs` (`#![forbid(unsafe_code)]`), no
  I/O; catalog rows are fixture data.

## Implementation Plan

1. `src/pgrole.rs`: `PgRoleEnvelope` (host-declared), `EffectivePrivileges`
   (host-collected inventory), `PgRoleGate` (subset-verified constructor),
   `StatementVerdict`/`PgRoleError`/`DenyClass`, `classify_statement`,
   fail-only escalation pins.
2. `tests/issue_036.rs`: inventory subset verification + allowed
   transaction demo (BEGIN → SELECT on declared table → INSERT on declared
   writable → COMMIT); per-escalation refusals (DROP, COPY, SECURITY
   DEFINER call, SET ROLE / SET SESSION AUTHORIZATION, CREATE EXTENSION,
   ALTER ... OWNER); over-privilege inventory refusals (superuser flag,
   extra readable table, ownership, undeclared membership, disabled RLS,
   definer function, function outside executable set); case discipline;
   multi-statement refusal; redaction.
3. Wire `tests/issue_036` (justfile, verification.md), evidence, NEXT.md.
4. Fresh critical-risk review before closure.

## Verification

`cargo test --locked --workspace --test issue_036 -- --nocapture`;
`just check`; `just deps`. No KVM, no live PostgreSQL (inventories are
fixture data); counts/prerequisites in `docs/evidence/036.md`.

## Security Impact

The declared authority envelope is now checked against the *effective*
upstream privileges, so a role name alone can never stand in for real
privileges; every escalation shape in the issue refuses with a named
class. Honest status: subset verification VERIFIED at the fixture level;
real catalog probing and live PostgreSQL behavior UNKNOWN; full SQL
parsing UNSUPPORTED (deliberately out of scope per ARCHITECTURE).

## Rollback

Remove `src/pgrole.rs`, `tests/issue_036.rs`, `docs/evidence/036.md`,
plan, wiring. No core or state changes.

## Progress

Implemented on `issue-36-pg-role-enforcement` (this session):
`src/pgrole.rs`, `tests/issue_036.rs` (14 tests), NEXT.md, justfile/
verification wiring (288/287 tests, 32 compile-fail doctests).

## Outcome

Fresh critical-risk review completed; findings and dispositions are in
`docs/evidence/036.md`: the MEDIUM UPDATE/SET-clause contradiction is
resolved (the assignment clause is legal in data leads; SET ROLE/session
still escalates); role attributes (`bypass_rls`, `createrole`,
`createdb`, `replication`) are modeled and refuse construction; JOIN/
comma/INSERT-SELECT sources verify against the envelope; FOR UPDATE
refuses (`LockingRefused`); duplicate envelope grants refuse; the token
bound is exact; doctest/lint counts sync; the FunctionCall shape is
strictly schema-qualified. 14/14 harness tests green; `just check`/
`just deps` green.
