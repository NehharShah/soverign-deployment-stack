# PostgreSQL authority-report classification plan

## Purpose

Issue #37 (M3 — reporting; risk: high, phase: 3): add the database
authority **report classification** — the authority report describes
upstream role enforcement and residual SQL effects without inventing
query semantics, never infers a denial from a role name, and yields
UNKNOWN when the privilege inventory is unavailable (INV-001/004/005/
011/012/013/014; ADR-0001, ADR-0004).

## Context

Dependencies #36 and #9 closed. #36's verified `PgRoleGate` holds the
subset-verified role facts; this issue turns those facts (plus the
declared approval set) into an honest per-order classification for the
future `sovereign prove` report — the classification layer the
postgre arc reports through. Host-only Rust; no trusted-core change to
prior modules except a facts accessor on the #36 gate.

## Decisions

- **Name independence is structural (the acceptance honeypot).** The
  classifier takes the role label as display metadata only — it is never
  an input to any branch. Verdicts are computed exclusively from (a) the
  declared approval set and (b) the verified role facts (derived from the
  #36 subset-verified inventory: ownership/membership flags ⇒
  `can_drop`/`can_role_switch`; superuser-derived `can_create_extension`;
  server-always-true `can_set_session`). The harness proves name
  independence adversarially: hostile role labels ("readonly-never-drop",
  "super", "no_drop", "admin") produce byte-identical verdicts.
- **Unknown on unavailable inventory (INV-014).** Without verified facts,
  every declared order classifies `Unknown{inventory-unavailable}` —
  neverDenied, never ENFORCED.
- **Per-order classification once facts exist:**
  - declared and approved → `Permitted` (declared approval);
  - not approved and the role *cannot* do it upstream (#36 verified: no
    ownership, no memberships, not superuser — e.g. a plain app role
    cannot `DROP`) → `UpstreamEnforced` with provenance
    `RoleInventory`;
  - not approved but the *upstream itself would allow* it if reached
    outside the connector (e.g. `COPY` on the declared readable set, own-
    session `SET`) → `ConnectorRefused` with the **residual SQL effect**
    stated as a constant fact — the connector's refusal is classification
    at our layer, never a claim that the server enforces it;
  - unmodeled order kinds → `Unknown{unmodeled-order}` (never a denial).
- **No invented query semantics.** Residual effects are constant factual
  statements about the upstream role privileges; the classifier parses
  no SQL and models no row/table semantics (ARCHITECTURE's PostgreSQL
  row: upstream enforcement is an explicit provenance field).

## Implementation Plan

1. `pgrole.rs`: add `PgRoleGate::facts()` → `PgRoleFacts` (verified role/
   database, `can_drop`, `can_create_extension`, `can_role_switch`,
   `can_set_session`, readable/writable sets).
2. `src/pgreport.rs` (`#![forbid(unsafe_code)]`): `PgAuthorityReport`
   (from approved orders + verified `PgRoleFacts`), `without_inventory`
   (all-UNKNOWN), `classify(order)` → `OrderClassification`
   (`Permitted` / `UpstreamEnforced{provenance}` / `ConnectorRefused{
   residual}` / `Unknown{reason}`), `ResidualEffect` constants,
   compile-fail constructor gate.
3. `tests/issue_037.rs`: no-inventory UNKNOWN battery; name-independence
   battery across hostile labels; per-order enforcement mapping driven
   from verified facts (drop/truncate/extension/role-switch enforced;
   copy/session-setting refused-with-residual; declared read/write
   permitted; unmodeled-unknown); provenance constants; redaction.
4. Wire `tests/issue_037` (justfile, verification.md), evidence, NEXT.md.
5. Fresh high-risk review before closure.

## Verification

`cargo test --locked --workspace --test issue_037 -- --nocapture`;
`just check`; `just deps`. No KVM, no live PostgreSQL; counts and
prerequisites in `docs/evidence/037.md`.

## Security Impact

Closes the PostgreSQL reporting honesty gap: a report can no longer claim
SQL restrictions the connector does not enforce — it names upstream
enforcement only where the verified inventory proves it, marks the
connector-attributed refusals as connector attribution with their
residual upstream effects, and yields UNKNOWN otherwise.

## Rollback

Remove `src/pgreport.rs`, `tests/issue_037.rs`, evidence, plan, wiring;
the `facts()` accessor in pgrole.rs; no state changes.

## Progress

Implemented on `issue-37-pg-authority-report` (this session):
`src/pgreport.rs`, `tests/issue_037.rs` (9 tests), `PgRoleGate::facts()`
in pgrole.rs, NEXT.md, justfile/verification wiring (297/296 tests,
32 compile-fail doctests).

## Outcome

Fresh high-risk review completed; verdict before fixes was DO NOT MERGE.
Findings and dispositions in `docs/evidence/037.md`: the HIGH (facts
derived from the declared envelope rather than the effective inventory)
was resolved by anchoring facts to the verified effective inventory;
MEDIUMs resolved (extension semantics, approved deny-by-construction
annotation); LOWs resolved (sanitization rejection, prefix validation,
distinct residuals, gate-anchored provenance, non-vacuous honeypot).
9/9 harness tests green; `just check`/`just deps` green.
