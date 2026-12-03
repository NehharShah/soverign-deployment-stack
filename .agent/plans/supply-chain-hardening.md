# Dependency/supply-chain hardening plan

## Purpose

Issue #81 / work item **081**: unreviewed dependencies and stale
tooling can weaken trusted components independently of application
code. Document the audited pins, allowed sources/licenses, advisory
handling and tool-update process; a known-advisory fixture, a source
substitution or an unapproved license BLOCKS CI; no insecure TLS or
checksum override exists. INV-001/004/005/011/012/014. Blockers #7
/#54 closed.

## Decisions

- `docs/enterprise/supply-chain.md`: the documented policy — the
  audit/pin process (every pin exact, an engine bump is a reviewed
  diff), the allowed-sources table (crates.io only; no git deps; the
  in-research crates with their own deny.tomls), the license
  allow-list and per-crate exceptions with reasons, the advisory
  process (cargo audit on every gate; an advisory is ignored ONLY
  with a measured, version-scoped, re-review-on-bump comment), the
  tool-update process (deps/deny/audit gates, CI ordering), the
  TLS/checksum posture (no .cargo/config overrides exist, verified).
- `tests/issue_081.rs`: the static anti-regression pins over the
  policy files — the exact-pin discipline, the sources/deny config,
  the advisory ignore carrying its measured reason, the license
  exceptions, the absence of TLS/checksum overrides, the research
  crates' isolation, and the document's INV-014 classification.
- No production change; the gates themselves are the enforcement.

## Verification

`cargo test --locked --workspace --test issue_081 -- --nocapture`;
`./scripts/check.sh`; `just deps`. Host-only.

## Rollback

Remove the doc and test suite.
