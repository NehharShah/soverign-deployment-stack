# SPDX SBOM ingestion and artifact association plan

## Purpose

Issue #51 (area: build, risk normal, phase 4): associate an SBOM with
the exact artifact and record scanner/version/coverage — malformed
SBOMs, unmatched digests and incomplete scans never count as complete
inventory. INV-007/014/015. Blocker #50 closed.

## Decisions

- Strict SPDX 2.3 JSON subset (shared `strictjson` parser; duplicate
  keys refuse; unknown fields refuse at every scope; 64 KiB/64-package
  bounds).
- `ScanRecord::record` binds document → exact `#50` digest + scanner
  identity; zero-package or unprovenanced documents refuse
  (`EmptyInventory`/`IncompleteScan`).
- Coverage label constant: `only-the-packages-the-scanner-emitted`;
  no complete-inventory boolean exists (INV-014).
- Scanner is an identity label (INV-015); generation stays with the
  real Syft tool (existing-tooling boundary, like `#50`'s fetch).

## Verification

`cargo test --locked --workspace --test issue_051 -- --nocapture`;
`just check`; `just deps`. Host-only.

## Security Impact

Dependency inventory stays honest: identity exact, coverage explicit,
incompleteness refusing. VERIFIED at unit level.

## Rollback

Remove `src/sbom.rs`, tests, wiring, evidence, plan; strictjson stays.

## Progress

Implemented on `issue-51-spdx-sbom` (this session): `src/strictjson.rs`
(factor-out), `src/sbom.rs`, `tests/issue_051.rs` (5 tests), wiring,
evidence.

## Outcome

Fresh review required before merge.
