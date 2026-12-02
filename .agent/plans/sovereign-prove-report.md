# Sovereign prove human report plan

## Purpose

Issue #39 (M4 — reporting; risk: high, phase: 4): add the human-readable
`sovereign prove` **report renderer** — a structured document showing the
guest-compromise assumption, declared/enforced/evidence states, scope and
unknowns, deliberately oblivious to the command's name: nothing in it may
claim proof or a secure boolean (INV-001/004/005/011/012/014; ADR-0001,
ADR-0004).

## Context

Dependencies #38 closed (the graph analyzer) and #9 closed (scoped
claims). The reporter consumes only verified-shape inputs — the `#38`
analyzer report, the `#37` order classifications and the `#9`-shaped
`ClaimState` evidence vocabulary — and renders a fixed-structure text
document. Host-only Rust; no CLI wiring (the command itself lands later;
this is the report's content layer with the honesty properties pinned).

## Decisions

- **INV-001 as a header section, always.** The report opens with the
  guest-compromise assumption stated verbatim: every security claim is
  conditional on a fully compromised guest. This section is not optional
  and cannot be omitted by construction (it is part of the constructor's
  fixed output).
- **No unqualified proof/secure boolean.** There is no overall verdict
  field, no score, no boolean. Every state line renders through the
  `#9` `ClaimState` vocabulary (Proven/…/Unknown) with its scope; the
  renderer refuses by construction to print a state without a scope
  (states arrive pre-scoped from the caller's claims).
- **Missing enforcement data cannot appear as verified denial (the
  #37/#34 lesson at report level).** An order whose classification came
  from a non-inventory layer renders as `Decl(ared)|Unknown` states with
  the provenance label; only `RoleInventory`-provenance renderings may
  use the words "upstream enforces". A report built without an analyzer
  or classification inputs renders every order as UNKNOWN with reason
  labels — the same structural UNKNOWN-on-missing-analysis discipline as
  #37/#38.
- **Sections:** (1) assumption, (2) intended authority (declared
  envelope), (3) enforcement attribution per order (from #37 entries, if
  provided), (4) evidence claims (from #9-style scopes, if provided),
  (5) unknowns (from #38 unknowns, if provided) — each section optional
  except the assumption; absence of data renders "not available" lines,
  never defaults to verified.
- **`report()` command-name hazard:** the module doc and every rendered
  header states "this document is not proof"; the string "proof" appears
  only inside that negation.

## Implementation Plan

1. `src/provereport.rs` (`#![forbid(unsafe_code)]`, no I/O, no deps):
   `ProveReportSection` inputs (`DeclaredAuthority`,
   `EnforcementAttribution` from #37 entries, `EvidenceClaim` from
   `ClaimState`+scope, `UnknownSection` from #38 unknowns),
   `ProveReport::render() -> String` with fixed sections; compile-fail
   gates (no boolean conversion; no self-assembled report).
2. `tests/issue_039.rs`: render with all sections (asserts the assumption
   header, scope-qualified states, provenance-attributed enforcement);
   no-data report renders not-available lines (never verified); missing
   enforcement data renders UNKNOWN states (never verified denial);
   "proof"/"secure" string hazard assertions; redaction.
3. Wire `tests/issue_039` (justfile, verification.md), evidence, NEXT.md.
4. Fresh high-risk review before closure.

## Verification

`cargo test --locked --workspace --test issue_039 -- --nocapture`;
`just check`; `just deps`. Host-only; counts/prerequisites in
`docs/evidence/039.md`.

## Security Impact

The honesty layer for the reporting surface: gives operators the
assumption, declared/enforced/evidence states and unknowns in a fixed
shape that cannot be mistaken for proof. VERIFIED at fixture level;
live data UNKNOWN.

## Rollback

Remove `src/provereport.rs`, `tests/issue_039.rs`, evidence, plan,
wiring; no core or state changes.

## Progress

Implemented on `issue-39-prove-report` (this session): `src/provereport.rs`,
`tests/issue_039.rs` (10 tests), NEXT.md, justfile/verification wiring
(315/314 tests, 35 compile-fail doctests).

## Outcome

Fresh high-risk review completed; findings and dispositions in
`docs/evidence/039.md`: the HIGH (dropped claim conditions) and the three
MEDIUMs (free-text section forgery, a nonexistent compile-fail doctest in
the evidence, missing justfile/verification wiring) plus the LOWs
(provenance enforcement, scan-disclosure wording) are all resolved —
conditions render on every state line, untrusted text is escaped, the
`RenderedReport` compile-fail doctest exists, wiring and counts are real,
dishonest provenance pairings refuse (`DishonestInput`). 11/11 harness
tests green; `just check`/`just deps` green.
