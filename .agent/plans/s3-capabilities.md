# S3 bucket/prefix/operation capability plan

## Purpose

Issue #33 (M3 — Secretless Connectors; risk: critical, phase: 3): add the S3
capability narrowing — bucket, key-prefix and operation constraints on top of
the #32 SigV4 adapter — so an approved capability can reach only the declared
objects and the declared get/put operations, with a size budget, and nothing
broader. INV-001/003/005/010/012/013/014; ADR-0001, ADR-0004.

## Context

`#32` produces the SigV4 `Authorization` set for a capability-bound admitted
attempt. #33 narrows which AWS requests the connector family can reach at
all: the S3 object operation, in one declared bucket, under one declared
key-prefix, within one declared size budget. Host-only Rust; no KVM, no live
S3; the signing math is already vector-verified (#32).

## Decisions

- **Virtual-hosted endpoint is the only endpoint form:** the gate derives
  the bucket from the approved spec's endpoint host, which must parse as
  exactly `<bucket>.s3.<region>.amazonaws.com` for the pinned region.
  Path-style (`s3.<region>.amazonaws.com/bucket/key`), access-point aliases
  (`*.s3-accesspoint.*`), accelerate (`s3-accelerate`) and cross-region
  aliases refuse at construction and at signing — an alternate bucket or
  access point is never reachable. Bucket names must satisfy the S3 grammar
  (3..=63, `[a-z0-9.-]`, alphanumeric ends, no `..`, not an IP form).
- **Prefix + key literal discipline:** the capability declares a key prefix
  (connector path grammar, 1..=1024 bytes). A request is authorized only
  when the attempt's literal target is the approved prefix itself (the
  object at the prefix boundary) or lies inside it, with every remaining
  segment valid — percent-encoding, dot segments, backslashes, doubled
  slashes and over-long keys refuse (`KeyGrammar`, `KeyOutsidePrefix`).
  There is no prefix-wildcard API: `..` cannot climb out because segments
  do not validate.
- **Operations:** only Get- and Put-Object exist (`spec.method` must be
  GET or PUT at construction; anything else refuses). Delete and list have
  fail-only methods pinning named classes — no producing API.
- **Size budget:** `max_object_bytes` is host-owned; a PUT attempt declaring
  more refuses (`OversizedObject`) before signing. The body-length binding
  from #32 (`AttemptDrift{payload-length}`) still pins the signed bytes to
  the declared attempt.
- **Signing composition:** after capability enforcement the gate delegates
  to the #32 `AwsSigningPlan` (service `s3`, pinned region, `PayloadBound`
  profile — S3 signs `x-amz-content-sha256`), inheriting capability
  binding, expiry, account and drift refusals. All logging/audit stays
  redacted: bucket + prefix + key length, never key contents as audit
  fields beyond the redacted request facts (INV-013).

## Implementation Plan

1. `src/s3.rs` (`#![forbid(unsafe_code)]`): `S3Capability`
   (construction from `&ConnectorSpec` + region + account + prefix +
   budget), bucket grammar, `S3SigningError`/`DenyClass` (including
   `OversizedObject`, `UnsupportedOperation`, `DeleteUnsupported`,
   `ListUnsupported`, `UnsupportedEndpoint`, `KeyOutsidePrefix`,
   `KeyGrammar`), `authorize_and_sign(...) -> SignOutcome` (delegating to
   `AwsSigningPlan::sign`), fail-only `delete_object`/`list_objects` pins.
2. `tests/issue_033.rs`: happy Get/Put inside exact constraints (ignature
   bound into the approved bucket host); prefix-inside subkey; oversize
   refusal; encoding/traversal targets; alternate bucket host;
   path-style/access-point/accelerate/cross-region endpoint refusals;
   delete/list method refusals (construction + fail-only pins); key
   grammar/size refusals; cross-capability lease and expired lease still
   refuse (inherited); audit redaction.
3. Wire `tests/issue_033` (justfile, verification.md), evidence, NEXT.md.
4. Fresh critical-risk review before closure.

## Verification

`cargo test --locked --workspace --test issue_033 -- --nocapture`;
`just check`; `just deps`. No KVM, no live S3; counts/prerequisites in
`docs/evidence/033.md`.

## Security Impact

Closes the S3 side of the #32 boundary: the signing adapter can now only be
pointed at the declared bucket/prefix/operation/budget. Honest status:
capability enforcement VERIFIED at the fixture level; signing VERIFIED via
`#32`'s vector pins; live S3 behavior (bucket policy enforcement, region
resolution, access-point semantics at AWS) UNKNOWN.

## Rollback

Remove `src/s3.rs`, `tests/issue_033.rs`, `docs/evidence/033.md`,
`.agent/plans/s3-capabilities.md`, NEXT reference, wiring lines. No
authority beyond default deny; no persistent-state changes.

## Progress

Implemented on `issue-33-s3-capabilities` (this session): `src/s3.rs`,
`tests/issue_033.rs` (16 tests), `docs/evidence/033.md`, NEXT.md, justfile/
verification wiring (254/253 tests, 30 compile-fail doctests incl. one new
retargeted-S3-capability gate).

## Outcome

Fresh critical-risk review completed; findings and dispositions are in
`docs/evidence/033.md`: the MEDIUM segment-boundary defect in
`key_within_prefix` was fixed (slash-less prefixes are now segment-bounded;
false comment replaced), MEDIUM comment honesty fixed, LOWs resolved
(`UndeclaredPutSize` for undeclared PUTs, whole-bucket "/" prefix and empty
key refuse, evidence counts/wording corrected). 16/16 harness tests green;
`just check`/`just deps` green.
