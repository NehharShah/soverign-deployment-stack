# Air-gapped trust updates design plan

## Purpose

Issue #76 / work item **076**: the air-gapped DESIGN and import
verification PROCEDURE — an inventory of offline artifacts, trust
roots, updates, expiry and telemetry with a REPRODUCIBLE validation
plan; missing trust metadata, expired evidence and unaudited imports
can never fall back to online/unsigned trust. INV-001/005/014.
Blockers #75/#54 closed. Per the integrations doc's air-gapped row:
explicit import, root rotation, expiry and update procedures, not a
TLS/signature bypass.

## Decisions

- `docs/enterprise/airgapped-trust.md`: the design document with the
  artifact/trust-root/update/telemetry inventory, the import
  verification procedure (STEP-BY-STEP, reproducible — every step
  names its enforcing module or the honest bootstrap gap), the
  rotation/expiry tables, and the INV-014 classification.
- `src/airgate.rs`: the import-log mechanic — an `ImportLedger`
  recording artifact imports (digest, provenance bundle present,
  trust-bundle generation, expiry) with denials for
  missing-metadata/bundle-absent/expired/unaudited-bulk. The never-
  fallback rule: failures NEVER open an online/unsigned path.
- `tests/issue_076.rs`: the ledger pins + the document pins.

## Verification

`cargo test --locked --workspace --test issue_076 -- --nocapture`;
`just check`; `just deps`. Host-only.

## Rollback

Remove the doc, module, tests, evidence, plan.
