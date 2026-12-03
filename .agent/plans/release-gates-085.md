# Release gates and public documentation plan

## Purpose

Issue #85 / work item **085**: check the 20 release criteria in
docs/release-gates.md against real recorded evidence — with honest
classifications, limitations and reporting ownership. NO release
label/publishing: bootstrap CI never counts as runtime validation.
INV-004/011/012/014/015. Blockers all closed.

## Decisions

- docs/release-gates.md is reworked from the 20 UNMET checkboxes into
  a per-criterion verification table: criterion → the recorded
  evidence artifacts → classification (using the INV-014 closed
  vocabulary: ENFORCED/VERIFIED/OBSERVED/DECLARED/UNKNOWN/FAILED for
  what applies) → the limitation that scopes it. The document keeps
  the explicit "no release label" ownership statement.
- The hardware-scoped criteria (containment rows) carry their
  verified-per-suite KVM status with the current environment
  condition (Actions billing; the consolidated rounds DECLARED/UN-
  KNOWN) — never collapsed into a boolean "done".
- tests/issue_085.rs: pins — all 20 criteria as rows, every row cites
  existing evidence docs, classification vocabulary only, the
  no-release-label statement present, the limitations record present
  (and its fresh-review record referenced).
- docs/evidence/085.md: the fresh verification round — re-executed
  representative commands (check/deps/benchmark self-check/host-checks
  plus spot suites), the per-criterion matrix, limitations, and the
  reporting ownership.

## Verification

Host-runnable in this workspace: the re-executed commands above +
`cargo test --locked --workspace --test issue_085`; `just check`;
`just deps`. Hardware-scoped rows stay honestly UNKNOWN/DECLARED.
