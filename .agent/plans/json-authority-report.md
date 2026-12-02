# Versioned JSON authority report plan

## Purpose

Issue #40 (M4 — reporting; risk: high, phase: 4): add the **versioned JSON
evidence report** — automation reads the same scoped evidence and unknowns
as the human report without fragile text parsing. INV-001/004/005/011/012/
014; ADR-0001, ADR-0004.

## Context

Dependency #39 closed (PR #128). The human renderer established the
honesty layer; this issue adds the machine-readable twin with the same
claims under a versioned schema: artifact/policy/adapter/config/evidence
identifiers, unknown states, stale-evidence marking, and residual
assumption records — none of which can flip to a green default.

## Decisions

- **Versioned schema, strict JSON (`deny_unknown_fields`), same wire
  discipline as #27/#28/#32-facto established in this series.** Version 1
  only: unknown versions refuse; unknown fields refuse; no defaults.
- **Scope/evidence identifiers verbatim.** Artifact/policy/adapter/config
  identifiers ride inside each claim entry (subject, property, conditions,
  state, evidence producer/reference/timestamp); provenance for each
  entry names where the state came from.
- **Unknown/stale/honest states survive serialization:**
  - `Unknown` states serialize as `"Unknown"` with their
    `inventory-unavailable`-style reason attached in the section's unknown
    list;
  - **stale evidence** is *marked*: an evidence record older than the
    report's evaluation instant can be labeled `stale: true` at the
    section level (the report carries `evaluation_timestamp`; claims whose
    evidence predates it by a caller-supplied threshold render
    `"stale": true`) — never silently green;
  - **residual assumptions are explicit entries** in the report root:
    an omitted residual render is a schema violation
    (`missing-residuals` refuses), so "the report forgets to say what it
    cannot enforce" cannot happen by omission.
- **No green default possible by construction:** the root has no
  pass/fail/secure field at all; only per-claim states, unknowns and
  residuals. Building the report from scratch without at least the
  recorded evaluation instant and produced-by identifier is refused.
- Reuse: the report renders `#9` `Claim`s (state/scope/evidence — same
  types as #39) and `#38` `UnknownReason`s; no invented semantics.

## Implementation Plan

1. `src/jsonreport.rs` (`#![forbid(unsafe_code)]`, serde only, no new
   deps): `JsonAuthorityReport` (serialize/deserialize, `deny_unknown_fields`),
   `ReportMetadata` (version, produced_by, evaluation_timestamp,
   artifact/policy/config identifiers via `#9`-style metadata validation),
   claim/evidence entries mirroring `#9` types (state, subject, property,
   conditions, producer/reference/timestamp, staleness), residuals and
   unknown entries; `eq`/validate and round-trip `to_json`/`from_json`.
2. `tests/issue_040.rs`: round-trip documented schema; unknown fields and
   versions refuse; stale-evidence marking; missing residuals refuse;
   metadata validation; no green defaults (no root boolean field); absent
   claims render empty but complete schema; redaction.
3. Wire `tests/issue_040` (justfile, verification.md), evidence, NEXT.
4. Fresh high-risk review before closure.

## Verification

`cargo test --locked --workspace --test issue_040 -- --nocapture`;
`just check`; `just deps`. Host-only; counts/prerequisites in
`docs/evidence/040.md`.

## Security Impact

Automation-ready honesty: serialization of the INV-014 vocabulary with
staleness/unknown/residual preservation. VERIFIED at fixture level; live
data UNKNOWN.

## Rollback

Remove `src/jsonreport.rs`, `tests/issue_040.rs`, evidence, plan, wiring;
no core or state changes.

## Progress

Implemented on `issue-40-json-authority-report` (this session):
`src/jsonreport.rs`, `tests/issue_040.rs` (7 tests), NEXT.md, justfile/
verification wiring (322/321 tests, 36 compile-fail doctests).

## Outcome

Pending closure: adversarial self-review done (7/7 harness green).
Fresh high-risk review required before merge.
