# OCI digest ingestion plan

## Purpose

Issue #50 (area: build, risk: high, phase 4): fetch/validate manifests
and layers by digest with extraction containment — mutable references
and unsafe layer extraction can substitute executable content or reach
host paths. INV-001/005/007/014. Blockers #6/#25 closed.

## Decisions

- **Digest-only references.** `Digest::parse` accepts exactly
  `sha256:<64 lowercase hex>`; anything else (tags, names) refuses
  (`TagReferenceRefused`) — tag drift cannot be resolved because no
  tag is ever accepted; non-canonical digest spellings refuse
  (`BadDigest`).
- **Two-way verification.** The store accepts bytes only when their
  SHA-256 matches the reference, and ingestion re-checks both the
  digest and the manifest-recorded byte size at read time
  (`LayerDigestMismatch`/`LayerSizeMismatch`).
- **No decompressor, so no decompression bombs.** Only the
  uncompressed OCI layer media type is accepted; gzip/zstd/docker
  types refuse (`UnsupportedLayerMediaType`) — the bomb class is
  structurally absent rather than mitigated.
- **Structural extraction containment.** A raw ustar walker (no new
  dependencies): clean relative paths only (no absolute, no
  `.`/`..`, no empty components, backslash travel refused), hardlinks/
  symlinks/devices/sockets/FIFOs each refused with their own class,
  byte and entry budgets enforced before anything yields
  (`ExtractionBudgetExceeded`), and extraction returns declarative
  `(path, size)` entries — no filesystem writes exist in this module.
- **Strict manifest** (`#19` class): schema version 2, OCI media
  types, unknown fields refused in all three scopes, 16 KiB size
  bound, max 8 layers.

## Implementation Plan

1. `src/oci.rs`: Digest/LayerStore/ParsedManifest/ingest/extract + a
   compile-fail gate on forged digests.
2. `tests/issue_050.rs`: reference refusals, two-way verification,
   strict-manifest refusals, traversal/special-entry denials, clean
   extraction, budget refusals, compressed-type refusal.
3. Wire justfile `test-integration`, verification.md rows.
4. `docs/evidence/050.md`; fresh high-risk review before closure.

## Verification

`cargo test --locked --workspace --test issue_050 -- --nocapture`;
`just check`; `just deps`. Host-only; counts/prerequisites recorded in
`docs/evidence/050.md`.

## Security Impact

The ingestion boundary substitutes nothing and extracts nothing
unsafe: only digest-vouched bytes, only uncompressed layers, only
contained paths. VERIFIED at unit level; registry interaction and
live pulls UNKNOWN (existing-tooling boundary).

## Rollback

Remove `src/oci.rs`, tests, wiring, evidence, plan; no other crate
changes.

## Progress

Implemented on `issue-50-oci-digest-ingestion` (this session): module,
harness (7 tests), wiring.

## Outcome

Harness green, gates green. Fresh high-risk review required before
merge.
