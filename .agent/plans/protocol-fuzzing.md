# Protocol and manifest fuzz targets plan

## Purpose

Issue #77 / work item **077**: bounded reproducible fuzz SMOKE over
the untrusted-input parsers — truncation, length overflow, unknown
version and PARSER DIFFERENTIALS must not panic and must not change
authorization meaning. INV-001/004/005/011/012/014. Blockers
#14/#19/#25 closed.

## Decisions

- NO new dependency (cargo-fuzz/arbitrary are dev-heavy and the
  locked, reviewed-deps policy favors the deterministic approach): a
  SEEDED, LENGTH-BOUNDED fuzz smoke in `tests/issue_077.rs` — a small
  deterministic mutator (bit flips, byte deletions, truncations,
  splice/length-overflow fields, version swaps) seeded from the
  corpus, run over N bounded iterations per seed: fully reproducible
  (same seed → same inputs, printed on failure as the regression
  input).
- Targets: `crates/protocol` ingress AppRequest/AppReply encode↔decode
  and frame receive ({}) bounds; `src/manifest.rs::Manifest::parse`
  (unknown version, truncated fields, length overflow); the 067
  strict-JSON path (unknown fields, duplicate keys --- already
  covered but re-exercised via the mutator).
- INVARIANTS under fuzz (in-band checks, not just no-panic): decode
  of ANY input either errors (named class) or returns a record whose
  re-ENCODE is byte-identical (differential: round-trip identity);
  Manifest::parse accepts only version-1; no input panics; the
  corpus carries the crash-regression seeds (truncation, overflow,
  unknown-version) with their expected named denials.
- Corpus + seeds live in the test file; everything host-only,
  deterministic, no external fuzzer dependency (INV-015).

## Verification

`cargo test --locked --workspace --test issue_077 -- --nocapture`;
`just check`; `just deps`. Host-only.

## Security Impact

Malformed untrusted input can neither crash the gateway nor change
authorization semantics — pinned differentially under a bounded,
reproducible fuzz smoke.

## Rollback

Remove the test file (no production change).
