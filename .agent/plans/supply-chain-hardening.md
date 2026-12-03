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

## Review findings and their disposition

- **H1 (fresh review, lenient pins)**: the first-pass scan filtered
  lines containing `version = "` and MISSED the three caret-shaped
  shorthand specs (`sha2 = "0.10"`, `serde = "1.0.228"`,
  `serde_json = "1.0"`), so the doc's "every direct dependency pinned
  EXACTLY" claim was not enforced. CLOSED by actually pinning the
  three exact (Cargo.toml + the resolved versions in Cargo.lock), and
  by replacing the line filter with a structural scan over every
  `name = value` entry in every dependency section (shorthand, inline
  table, path-with-version and dotted/target headers all covered;
  path-only and caret specs are violations).
- **H2 (fresh review, dishonest audit posture)**: `cargo audit` was
  allowed to exit green on unmaintained/yanked WARNINGS, so a
  re-entered yanked crate never failed the gate. CLOSED by bumping
  the one yanked occupant (pin-project-lite 0.2.18 -> 0.2.19) and
  running every audit invocation with `-D warnings` plus an explicit
  `--ignore` mirrored from deny.toml's reasoned record — the test
  asserts gate flags and records cannot drift apart.
- The interrupted first attempt's half-finished in-tree edits (the
  always-true placeholder assert and an untracked stray audit.toml)
  were discarded rather than completed; the two findings above were
  re-implemented from their substance.

### Round 2 (fresh re-review after the round-1 fixes)

- **CRITICAL**: the first structural scan classified section headers
  after the `!contains('=')` guard — but a header
  (`[dependencies]`) carries no `=`, so it was skipped and the scan
  visited ZERO entries while staying green (the manifest happened to
  be genuinely exact). CLOSED: header classification reordered before
  the guard; the scanner now reports its visited count (asserted as
  in_range at root and members) and a canary test rejects hostile
  manifests in every entry shape and proves the benign visited count.
- **HIGH**: four member-crate caret specs (transport sha2/serde_json,
  protocol/guest-bridge serde_json) contradicted the new member
  exactness claim, and the member scan's inline-table filter could
  not see shorthand specs. CLOSED: all four closed as exact pins; the
  single shared scanner (both entry shapes) now runs over every
  member manifest; git-dep refusal extends to member manifests.
- **HIGH**: the drift pin was one-directional (records → gate flags),
  so an appended unrecorded `--ignore` bypassed it while cargo-deny
  (v2 defaults) let unmaintained-class warnings through. CLOSED: flag
  set vs record set asserted EQUAL in both directions.
- **HIGH**: the override scan missed the extension-less
  `.cargo/config` spelling (cargo honors both) and skipped every
  non-.cargo dot-dir. CLOSED: both spellings, full directory walk
  (only .git/target/node_modules skipped), symlinks not followed
  (loop-safe).
- **MEDIUM**: evidence attributed 537 tests to `just test-integration`
  while the recipe did not include issue_081. CLOSED: the recipe now
  includes it (538 on Unix).
- **LOW**: "exercised by every audit run" and the "fails LAST"
  ordering overclaim reworded to the real state (chrono resolves in
  the workspace and cedar-eval locks; the gates are a separate CI job
  whose failure blocks delivery).

### Round 3 (verification-review residue)

- **MEDIUM**: docs/evidence/081.md had reverted on disk to a
  session-stale copy (the workspace's known write-vanishing anomaly):
  it claimed 7/7 and the old scanner description. Regenerated to the
  executed reality (8/8 with the canary; 538/537 integration counts;
  both config spellings; the CARGO_HOME disclosure) and committed
  immediately after a verification read.
- **MEDIUM (coverage)**: the scanner could not see dotted child-table
  declarations ([dependencies.some-dep] with a lenient version FIELD)
  or [build-dependencies] sections. CLOSED: both shapes are now
  visited (bare, dotted-suffix, and child-table prefixes for all
  three section families) and added to the hostile canary.

## Verification

`cargo test --locked --workspace --test issue_081 -- --nocapture`;
`./scripts/check.sh`; `just deps`. Host-only.

## Rollback

Remove the doc and test suite.
