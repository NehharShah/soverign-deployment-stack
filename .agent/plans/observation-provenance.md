# Observation-provenance and the Verified gate plan

## Purpose

Issue #207 (M1 breach-atlas schema, risk: high, phase: type-enforcement):
the M0 schema admits two fabrication paths — `Decision::with_observation(bool)`
is caller-attested (a one-line call can produce DENIED) and
`Evidence::Verified` is constructible anywhere. Both let a runner claim
independent enforcement without an instrument, violating attack-matrix
AT-020 (no guest self-report counts as evidence) and the INV-013/INV-014
honesty discipline. This issue makes the observation provenance
unforgeable at the type level. Depends on #206 (merged).

## Context

`crates/breach-atlas/src/lib.rs` at M0 carries an admitted gap in its own
crate documentation (M0 review finding F5/G1). The repo's established
"no API can express" pattern is private fields plus `compile_fail`
doctests (e.g. `src/spiffe.rs` TrustDomain, `src/vpcroute.rs`
HostVpcRoute); the API BOUNDARIES row of `docs/verification.md` counts
the workspace's compile-fail gates (68 at M0). Digest discipline: sha2
pinned `=0.10.9` workspace-wide (RustCrypto), used by #012 prepare
digests and the guest-image recipe.

## Decisions

- **One record, both facts.** A `Decision::observed(&InstrumentRecord)`
  derives the outcome AND the observedness from the SAME typed host-side
  instrument record (gateway event / destination listener / canary
  entry) and stores the record's SHA-256 digest. No bool survives: the
  `with_observation(bool)` constructor is removed, so a Denied outcome
  is inexpressible without a digest-bound instrument record.
- **Digest input typing.** `ObservationToken` has private fields and no
  constructor taking a string: a guest-supplied string cannot become a
  token (compile-fail gate). The token itself is opaque; the digest input
  type is `InstrumentRecord`.
- **Verified behind a wrapper.** `Evidence::Verified` becomes a loaded
  variant carrying a private-field wrapper (`VerifiedBundle`): token +
  artifact digest + replay instructions. Constructing the wrapper requires
  all three replay-chain pieces; constructing `Evidence::Verified(..)`
  outside the crate is impossible because the wrapper's fields are
  private (compile-fail gate).
- **Parse refuses mismatched digests.** `ProbeResult` gets a custom
  `Deserialize` that refuses any bundle where the evidence claims
  Verified but the decision's token digest differs from the wrapper's
  token digest (the "serialize a bundle with mismatched token digest:
  parse refuses" negative test). In-memory `coherent()` mirrors it.
- **Wire vocabulary unchanged.** SCREAMING_SNAKE_CASE labels are pinned
  by the existing M1 tests; `VERIFIED` stays the label for the wrapper.

## Implementation Plan

1. Failing-first: add negative tests (missing token does not construct
   Denied; wrapper requires replay chain; mismatched digest parse
   refuses) and compile-fail doctests.
2. Implement the types; update the existing 11 tests to build decisions
   from instrument records.
3. Update `docs/breach-atlas/EVIDENCE_SCHEMA.md` (drop the superseded M0
   caveat, describe the enforced mechanism), the counts in the API
   BOUNDARIES row of `docs/verification.md`, reconcile `.agent/NEXT.md`.
4. Verify: `cargo test --locked -p sovereign-breach-atlas`,
   `cargo test --locked --workspace --doc`,
   `cargo clippy --locked -p sovereign-breach-atlas --all-targets -- -D warnings`,
   `cargo fmt`, full `cargo test --locked --workspace`.
5. Fresh reviewer subagent over the diff (high-risk: type-system
   enforcement change). Resolve HIGH/CRITICAL before merge.
6. PR with executed test counts; squash merge at the verified head SHA.

## Verification

Commands above; no hardware or services required. rust-toolchain.toml
pins the toolchain; sha2 stays `=0.10.9` (already in Cargo.lock).

## Security Impact

Strengthens INV-013/INV-014 (no authority inflation: enforcement claims
now require instrument-bound digests; honest status vocabulary is
type-enforced rather than caller-attested). Weakens nothing: the M0
caveat is removed because the gap is closed, not re-attributed. Trusted
inputs: host-side instrument records only; untrusted inputs (guest
strings) can never reach token construction or Verified composition.

## Unknown assumptions / stop conditions

The excerpt construction of a fabricated `InstrumentRecord` by a
malicious runner adapter remains POSSIBLE in-crate (the repo's standard
"no API can express" boundary — compiles only for code inside the process
that already holds host-side facts); this is recorded honestly in the
schema doc. If a reviewer shows an escape that lets an untrusted guest
string become a token or an unobserved outcome read as observed,
stop and report.

## Rollback

Revert the single commit; the M0 schema is byte-recoverable from main's
history. No persistent state, credentials or authority are touched; the
crate has no wire consumers outside this branch (M1 pending).

## Discoveries (update)

Fresh independent review found the derived `Deserialize` impls were a
second public constructor (HIGH): wire bytes could mint a token, an
arbitrary 64-hex decision could read observed, and a coherent VERIFIED
bundle was fabricable end-to-end from wire data. Resolved by removing
`Deserialize` from `ObservationToken`/`VerifiedEvidence`/`Evidence`
(compile-fail gates pin it), re-applying the chain+mismatch meters
inside the `ProbeResult` wire path, introducing
`Decision::record_integrity` as the verifier-side recomputation check,
and scoping every doc claim to construction-time unforgeability +
wire self-consistency. Also fixed: the observed wire branch now
requires ALLOWED/DENIED (doc previously overclaimed), and
`Decision::observed` returns `None` for destination-listener/canary
records (only gateway events carry boundary verdicts — an unarrived
connection must never read as refused). Review record:
`docs/breach-atlas/ADVERSARIAL_REVIEW.md` M1 section.

## Outcome

Complete pending merge: 19 crate tests, 8 crate compile-fail gates
(76 workspace doc gates), 661 workspace tests, clippy `-D warnings`
clean, fmt clean, `just check`/`just deps` green at the branch head.
