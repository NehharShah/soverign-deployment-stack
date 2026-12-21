# Strict versioned deployment manifest plan

## Purpose

Implement issue #19 (M2 — Declarative Authority) from main `eb51c9d` after PR #105
merged: a versioned, typed manifest schema and a strict parser that rejects unknown
features instead of silently broadening defaults. Invariants exercised: INV-001
(the manifest is an untrusted declaration, never runtime authority), INV-004
(explicit authority only), INV-005 (fail closed on every error path), INV-011/012
(no silent broadening — unknown fields/constraints are admission failures, not erased
fields), INV-014 (errors state what was rejected without claiming evaluation).
ADR-0001/0003/0004; the ARCHITECTURE rule "do not invent a general policy language"
holds: the schema stays minimal and versioned, not frozen ahead of issue 020.

## Context

Blockers #8, #9, #18 are closed. The authority primitives (`src/authority.rs`) provide
validated `Workload`, `Operation`, `Resource`, `Constraint` (closed conjunctive set,
duplicate kinds rejected, zero rejected) and `Capability`. Issue #008's tests establish
the house style: exact identifiers, compile-fail API boundaries, errors that name
fields without echoing values. The manifest parser composes those primitives; it adds
no evaluator, no admission logic and no wire format (ADR-0004: "A manifest or model
proof is not runtime evidence").

## Trusted and untrusted inputs

Untrusted: every byte of manifest input, all keys, values and nesting. Trusted: the
parser and the authority constructors. The parser assumes nothing about input
provenance; a parsed manifest is a declaration, never a granted capability.

## Decisions

- Format: JSON, version 1. Top level: `version` (positive integer, exactly 1),
  `workload` (identifier string) and `capabilities` (array of objects with `name`,
  `operation`, `resource` — an object with `namespace`, `owner`, `name` — and
  `constraints`, an array of `{"kind", "limit"}` objects). Every field is required;
  there are no optional fields and no defaults: absence is a rejection, never an
  implicit broad value. An empty `constraints` array is the explicit, documented
  "no additional payload limits" of the authority module; an absent one is not.
- Trailing whitespace after a complete document is semantically empty and stays
  accepted (manifest files conventionally end with newlines); any non-whitespace
  trailing content is a Malformed rejection with the parser's line and column.
- Malformed-document diagnostics are position-only by construction (line and
  column; no token or message text from the parser), so no diagnostic can echo
  input values even when serde's messages change.
- The custom strict JSON tree stays: derived deny-unknown DTOs cannot express
  duplicate-key rejection with object context, and the tree also enforces the
  depth budget over unvisited positions. Revisit only if issue 020's compiler
  needs a different shape; the tree is private to the parser.
- Duplicate keys at any nesting level are rejected by a strict JSON tree visitor
  (custom serde `Visitor` with a seen-key set); the derived `serde` behaviour of
  last-write-wins is unacceptable for reviewable authority. Keys are schema field
  names, so duplicate-key diagnostics may name them; user values are never echoed
  (same discipline as `authority::ValidationError`).
- Bounds: input at most 16 384 bytes, tree depth at most 8, at most 64 capabilities,
  all as documented `pub const`s. `serde_json`'s own 128-recursion limit bounds the
  visitor; deeper-than-budget input is parsed then rejected with a `TooDeep` error.
- `limit` accepts only unsigned integers; floats, negatives and strings are type
  errors. Zero reaches `Constraint::max_request_bytes`/`max_response_bytes` and is
  rejected with the authority `ZeroLimit` error (zero must never mean unlimited).
- Unknown fields anywhere, unknown constraint kinds, unknown or missing versions,
  duplicate capability names, duplicate constraint kinds and identifier violations
  produce structured `ManifestError` values naming the object/field; none of them
  can be disabled, ignored or upgraded to a warning (INV-005/011/012).
- Dependency change: `serde` (1.0.228, derive) and `serde_json` (1.0) are added to
  the root `sovereign` crate. Both are already in the workspace lockfile via
  `sovereign-protocol`; no new crates enter the lock, and `cargo-deny` continues to
  gate licenses/sources. Hand-rolling a JSON parser would add more risk than the
  dependency.
- API boundary doctests: manifest fields stay private (no out-of-parser
  construction), and no `ManifestVersion` can be forged from an arbitrary integer.

## Progress

Branched `issue-19-versioned-manifest` from `origin/main` at `eb51c9d`. Read the issue,
ADR-0001/0003/0004, ARCHITECTURE, the authority/evidence modules and the #008/#009
tests. Implemented `src/manifest.rs` (strict JSON tree with object-context duplicate
diagnostics, total depth check, closed field sets, authority-primitive composition,
private fields with compile-fail doctests), the 13-test acceptance suite
`tests/issue_019.rs`, the `serde`/`serde_json` dependency edge (lockfile unchanged
beyond the root crate's edge), `just test-integration` wiring, verification counts and
`docs/evidence/019.md`. Local `./scripts/check.sh` green (12 doc-tests); the required
command passes 13/13.

## Discoveries

The root crate previously had zero dependencies; serde was workspace-shared already.
`serde`'s derived deserializers accept duplicate keys (last write wins) and cannot
express the required diagnostics, so the strict tree is hand-written on top of
`serde_json`'s parser, and duplicate detection happens during typed conversion where the
schema object is known. A first draft enforced depth only at visited positions and
lacked real unknown-field rejection; both were fixed before commit.

## Implementation Plan

1. `src/manifest.rs`: strict JSON tree (`duplicate-key-rejecting` visitor), bounds
   checks, typed conversion to `Manifest { version, workload, capabilities }` built
   from the authority primitives, `ManifestError` with structured diagnostics, API
   doctests. Wire `pub mod manifest;` into `src/lib.rs`.
2. `tests/issue_019.rs`: the documented minimal fixture parses to an exact structure;
   rejection coverage for unsupported versions, unknown fields/kinds, duplicates at
   every level, bounds, depth, types, zero limits, invalid UTF-8, trailing content,
   non-object roots, identifier violations, and diagnostics that never echo values.
3. Wire the test into `just test-integration` and `scripts`/`verification.md` counts;
   write `docs/evidence/019.md` with the executed counts from the required command
   `cargo test --locked --workspace --test issue_019 -- --nocapture`; update `NEXT.md`.

## Verification

`just check` (fmt, clippy `-D warnings`, all tests, doc tests with warnings denied,
doctests), `just deps` (cargo-deny), repository lint, and the issue command above on
this host — all are host-only Rust, so full local execution is possible. No KVM,
hardware or network is required or claimed. A failing parse path that silently
accepts is a FAILED check, never a warning.

## Security Impact

Declaration parsing only; no policy evaluation, admission, credential, network or
runtime authority is added. The risk is misuse of a parsed manifest as proof of
enforcement; docs and type docs explicitly deny that (ADR-0004).

## Rollback

No persistent state, no runtime authority, no guest interaction: reverting the commit
removes the parser. Parsed manifests exist only in caller memory.

## Outcome

Implemented and reviewed. Local and CI execution are green (run 44650219843 and the
post-review run): the required command passes 14/14, `just check` green including 12
doc-tests, and the integration filter reports 41 tests on Unix (40 on other platforms).
PR [#106](https://github.com/NehharShah/soverign-deployment-stack/pull/106) awaits user
review and squash merge; keep #19 open until then. Parser checks are VERIFIED for the
named commands; parsed manifests are DECLARED authority only (INV-014).
