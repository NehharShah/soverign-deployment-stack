# Host-side AWS SigV4 signing plan

## Purpose

Issue #32 (M3 — Secretless Connectors; risk: critical, phase: 3): add the
host-side authorized AWS signing adapter — SigV4 over vetted primitives,
pinned against the official AWS test-suite vectors — so an admitted guest
capability can invoke one approved AWS operation without ever receiving
reusable AWS credentials or choosing a broader signing scope.
INV-001/003/005/010/012/013/014; ADR-0001 (composition), ADR-0004.

## Context

Dependencies #28 and #31 closed. The adapter composes the established
connector patterns: `ConnectorSpec` (approved capability: host/method/path/
resource), capability-bound `Lease` (the admit-time digest binding from
`#30`), host-only outputs (immutable dispatch-ready structures). Guest-supplied
attempt dimensions are re-validated against the plan exactly as the #30
injection gate does. Host-only Rust; no KVM, no network to AWS, no live
federation.

## Decisions

- **Vetted primitives + official vectors (ADR-0001 discipline):** the
  signing-key derivation is HMAC-SHA256 over the RustCrypto `hmac` crate
  (`=0.12.1`; pulls `digest`/`subtle` — the only dependency delta) with the
  already-pinned `sha2`. The AWS canonicalization procedure is implemented
  in-crate and verified byte-for-byte against the **official AWS SigV4 test
  suite** vectors `get-vanilla` and `post-x-www-form-urlencoded`,
  retrieved verbatim from upstream-published copies of the suite and
  embedded as constants. The AWS SDK's `aws-sigv4` crate was rejected: it
  pulls the smithy/SDK dependency chain for one primitive (the tradeoff is
  recorded in Cargo.toml and the evidence doc).
- **Scope binding:** `AwsSigningPlan::new(spec, service, region, account,
  profile, content_type)` — plan is host-owned; `sign(lease, attempt,
  credential, timestamp, body)` refuses a lease minted for another
  capability digest (`CapabilityMismatch`), an expired lease
  (`LeaseExpired`), and any attempt drift (method/target/host/SNI/
  resource/scheme — `AttemptDrift`). Nothing guest-visible feeds the
  canonical request; guest-carried headers are never signed.
- **Service/region/account bound:** validated lower-case AWS tokens and an
  account scope token participate in the plan (and in the audit's scope
  string `<date>/<region>/<service>/aws4_request`).
- **Unsupported variants fail with named classes:** streaming
  (`UNSIGNED-PAYLOAD`), presigned URLs, SigV4a region-set, query-string
  operations and custom guest signed headers have fail-only methods pinning
  their refusal classes — no producing API exists.
- **Full-payload hash only:** the canonical payload hash is the SHA-256 of
  the actual host-side body; `HeaderProfile::PayloadBound` (S3 style) signs
  `x-amz-content-sha256`, `Standard` matches the generic-service vectors.
  `x-amz-security-token` (if a session credential) is a signed header.
- **No secret in any surface (INV-003/013):** `AwsCredential` is opaque
  (no `Clone`, redacted `Debug`); audits/`Display` are constant-text; the
  signature is public material by SigV4 definition; secrets never are.
- **URI discipline:** the canonical URI is the connector-grammar literal
  path verbatim; the official `get-utf8`/`get-space` vectors are pinned as
  refusals at the grammar (UnsupportedUri boundary).

## Implementation Plan

1. Add `hmac = "=0.12.1"` (dependency delta: `hmac`, `subtle`; deny.toml
   allow-list gains BSD-3-Clause with rationale).
2. `src/aws.rs` (`#![forbid(unsafe_code)]`): `SigningTimestamp` (civil UTC
   decomposition), `AwsCredential`, `HeaderProfile`, `AwsSigningPlan`
   (`sign` + fail-only variant methods), `SignedAwsRequest`, `SignOutcome`,
   `AwsSigningError`/`DenyClass`, `SigningAudit`, canonical request/STS/
   key-derivation.
3. `tests/issue_032.rs`: official vectors byte-for-byte; scope/body
   determinism; timestamp formatting; session-token signing + redaction;
   credential shape refusals; cross-capability/expired lease; attempt
   drift (method/resource/host/plaintext); host case insensitivity with
   canonical output; unsupported-variant pins; plan-shape refusals;
   secret-material surface scan; unsupported URI vectors refused at the
   grammar.
4. Wire `tests/issue_032` (justfile, verification.md), evidence, NEXT.md.
5. Fresh critical-risk review before closure.

## Verification

`cargo test --locked --workspace --test issue_032 -- --nocapture`;
`just check`; `just deps`. Required prerequisites: none beyond the pinned
toolchain (host-only Rust; vectors are data). No KVM, no live AWS.

## Security Impact

Adds a fail-closed AWS signing boundary: credentials stay host-side, scope
is capability-bound, unsupported variants are named refusals. Honest
status: SigV4 procedure VERIFIED against official vectors at the fixture
level; live AWS federation, STS issuing, and transport remain UNKNOWN
(INV-014).

## Rollback

Remove `src/aws.rs`, `tests/issue_032.rs`, `docs/evidence/032.md`,
`.agent/plans/host-aws-sigv4.md`, the NEXT reference, the justfile/
verification lines, and revert Cargo.toml/Cargo.lock/deny.toml. No
authority established beyond default deny; no persistent-state changes.

## Progress

Implemented on `issue-32-host-aws-sigv4` (this session): `src/aws.rs`,
`tests/issue_032.rs` (18 tests), dependency delta (hmac/subtle +
BSD-3-Clause license allow), `docs/evidence/032.md`, NEXT.md, justfile/
verification wiring (238/237 tests, 29 compile-fail doctests).

## Outcome

Pending closure. Fresh critical-risk review completed; its findings and
dispositions are in `docs/evidence/032.md`: the evidence-integrity HIGH
(the embedded POST signature was locally-derived, not official) was
resolved by fixing all provenance labeling and adding the genuinely
official `post-vanilla` vector (`5da7c1a2…`, independently recomputed and
byte-for-byte pinned); MEDIUM wording resolved; LOWs resolved (payload
length binding `AttemptDrift{payload-length}`, `AccountMismatch` class,
strict UTF-8 secret decoding, portability wart, verification doc row).
18/18 harness tests green; `just check`/`just deps` green.
