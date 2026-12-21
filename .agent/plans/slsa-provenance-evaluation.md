# SLSA/in-toto provenance evaluation plan

## Purpose

Issue #53 (area: build, risk: high, phase 4): signatures alone do not
establish the expected builder, inputs or production process — provenance
statements are evaluated against an explicit policy (builder id, subject
digest, material allow-list), and wrong anything denies.
INV-001/005/007/014. Blocker #52 closed.

## Decisions

- Real in-toto Statement v1 envelope (literal `_type`), SLSA provenance
  v1 predicate; subject digest match required against the policy
  digest; builder id exact; CLOSED material allow-list (every
  dependency must be policy-approved, every policy material must
  appear by name AND digest).
- Unknown fields refuse at every enforced scope; shared
  `strictjson` parser with the named `DuplicateKey` class; bounds
  64 KiB / 8 subjects / 64 materials.
- Trusted-adapter boundary exactly like `#50`-`#52`: the SLSA
  generator/cosign ecosystem runs outside; this module evaluates.

## Verification

`cargo test --locked --workspace --test issue_053 -- --nocapture`;
`just check`; `just deps`. Host-only.

## Security Impact

A valid signature on provenance from the wrong builder or materials
cannot authorize the artifact: builder/subject/materials evaluate as
named denials. VERIFIED at unit level.

## Rollback

Remove `src/provenance.rs`, tests, wiring, evidence, plan; the
strictjson depth bound remains shared.

## Progress

Implemented on `issue-53-provenance-evaluation` (this session):
`src/provenance.rs`, `tests/issue_053.rs` (5 tests), strictjson depth
8 with rationale, wiring, evidence.

## Outcome

Fresh high-risk review required before merge.
