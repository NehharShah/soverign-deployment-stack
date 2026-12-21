# Sovereign init — reviewable policy candidate plan

## Purpose

Issue #55 (phase 4, area: cli, risk: normal): application discovery produces
a **reviewable candidate authority** — never an approved policy. INV-014
(honest status), INV-015 (provider replaceability), ADR-0001 (composition),
ADR-0004 (evidence separation). Blockers #19 and #41 are closed.

## Context

The strict versioned manifest (#19) is the reviewable authority declaration.
This issue adds the generation path **in front of** it: detect supported app
metadata, derive what can be derived honestly, and emit a candidate document
that (a) cannot parse as a deployment manifest, (b) carries no approved
capability set, (c) lists every external dependency explicitly, and (d) is
produced without writing any file — the CLI routes the candidate to stdout,
so overwriting an existing user policy is impossible by construction.

## Decisions

- **One supported metadata format, byte-named.** `package.json` exactly;
  any other filename is `Unsupported` — format sniffing from content is
  refused, never guessed.
- **Strict minimal schema for the metadata itself.** Exactly
  `name`/`dependencies`/`devDependencies`; anything else refuses
  (`UnknownField`) — unsupported features are rejected, not ignored. All
  bounds enforced before work (64 KiB, 1024 dependencies), never truncated.
- **Dependency names are foreign data:** verbatim, bounded, no control
  characters, sorted deterministically; version strings are read but
  never authority-bearing.
- **The workload hint is not coerced.** A detected app name only becomes
  a validated `Workload` when it satisfies the `#19` identifier grammar;
  otherwise the candidate carries `"workload_hint": null` and the verbatim
  name — unknown stays explicit.
- **A candidate is not a policy.** Serialized state is the constant
  `"unreviewed-candidate"`, `requires_human_review` is true, and
  `approved_capabilities` is structurally required to be empty (writer
  never emits a non-empty set; reader refuses one). The candidate document
  contains fields the manifest parser rejects — a candidate can never slip
  in as a deployment manifest.
- **No filesystem writes anywhere in the generation path.** The library
  has no I/O; the CLI prints the candidate to stdout and exits.
- **INV-015:** nothing in the pipeline references any specific provider.

## Implementation Plan

1. `src/candidate.rs` (`#![forbid(unsafe_code)]`, no I/O):
   `MetadataKind` (exact-filename detection),
   `DetectedApp::detect(kind, bytes) -> strict minimal package.json parse`
   producing the verbatim app name, optional validated workload hint, and
   the explicit dependency list; `Candidate::generate(&DetectedApp)` →
   candidate document; strict `to_json`/`from_json` round-trip
   (`deny_unknown_fields`, schema version 1, refusal classes).
2. CLI: `sovereign init <metadata-file>` — detect, generate, print to
   stdout; missing/unsupported/failed reads exit non-zero without echoing
   input; `--help` updated.
3. `tests/issue_055.rs`: detection refusals, grammar-coercion refusal,
   unknown-dependency explicitness, bounds (size/dependency count),
   candidate-vs-manifest refusal, round-trip + reader refusals, CLI
   side-effect-free invocation and error paths, determinism.
4. Wire `tests/issue_055` (justfile, verification.md), evidence, NEXT.
5. Fresh review before merge.

## Verification

`cargo test --locked --workspace --test issue_055 -- --nocapture`;
`just check`; `just deps`. Host-only; counts/prerequisites recorded in
`docs/evidence/055.md`.

## Security Impact

Reduces setup work without creating an approved policy: every inferred
permission class stays OUT of the candidate, unknown dependencies are
explicit, and review is structurally mandatory. VERIFIED at fixture level;
live app discovery against real repositories is UNKNOWN until exercised.

## Rollback

Remove `src/candidate.rs`, `tests/issue_055.rs`, CLI wiring, evidence,
plan, justfile/verification updates; no core or state changes.

## Progress

Implemented on `issue-55-init-policy-candidate` (this session):
`src/candidate.rs`, `src/main.rs` (`init <metadata-file>`, stdout-only),
`tests/issue_055.rs` (11 tests), evidence, NEXT, justfile/verification
wiring (345/344 tests, 39 doctests).

## Outcome

Pending closure: harness green (11/11), `just check`/`just deps` green.
Fresh review required before merge.
