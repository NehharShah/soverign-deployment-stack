# AWS credential-exposure suite plan

## Purpose

Issue #34 (M3 — verification; risk: high, phase: 3): add the AWS
credential-theft attack suite — prove that successful signing (#32) and
capability narrowing (#33) leave AWS keys and session tokens absent from
every guest-observable surface, and that secret/session-token recovery via
a signed request, error, log or metadata path is a test failure. INV-001/
004/005/011/012/014; ADR-0001, ADR-0004.

## Context

Dependencies #33 closed. This is a verification issue in the same shape as
`#31`: no trusted-core change; the harness drives the #26/#32/#33 gates with
host-held AWS credentials and inspects every observable carrier (wire bytes
on a real upstream fixture, produced request fields, error Display/Debug,
audit summaries, guest frames, process environment). The signing math is
already vector-verified (#32).

## Decisions

- **Guest-observable carrier set (fixture-level):** (a) the bytes a
  permitted operation sends onto a real upstream socket (captured by the
  fixture); (b) every field of the produced `SignedAwsRequest` (header
  names/values, payload hash, Debug render); (c) every refusal display
  (error Display/Debug), audit summaries and denial classes across the
  full #29/#32/#33 refusal battery; (d) guest-constructed frames and
  hostile-response echoes round-tripped through the response gate; (e) the
  harness process's actual environment/args (the credential exists only in
  module scope — an env scan must find no canary material). Every surface
  is scanned for the secret key, the session token and the access-key id:
  the first two are test failures if found anywhere; the access-key id is
  public-by-SigV4 in the signed request only (never in guest frames,
  audits, errors or env).
- **Signed request itself cannot yield the secret:** the fixture captures
  the full wire request (including the signature and AKID) and asserts
  recovery is structurally blocked — no secret bytes in, no key-derivation
  material out, session token only inside the signed
  `x-amz-security-token` header of a host→AWS request.
- **Metadata paths:** the canonical header set is the fixed AWS set; the
  harness asserts no metadata-service endpoints, IMDS headers or tokens
  can appear (guest headers are never signed and admission restricts
  carried headers to accept/content-type).
- **Honest KVM/guest boundary (INV-001/014):** there is no real jailed
  guest in this fixture (the #10–#18 KVM pipeline's bridges and gate do not
  carry AWS operations yet). The "actual guest environment/files/args/
  metadata" inspection is therefore executed at the harness-process level
  (real env/args scan) plus the structural no-path proofs, and a real
  guest-resident scan is recorded UNSUPPORTED here — a KVM-suite residual
  for the runtime arc (#37+). The recovery-property itself (via signed
  request, error, log or metadata carrier) is a test failure in every case
  this fixture can produce.

## Implementation Plan

1. `tests/issue_034.rs`: the carrier-scan battery over an allowed S3 op on
   a recording upstream fixture (reuse the #31 fixture shape); the refusal
   battery output scans; guest-frame echo/canary bounce tests; env/args
   scans; metadata-shape assertions; storage-retrieval (echoed secret in a
   response) test; session-token placement assertions.
2. Wire `tests/issue_034` (justfile, verification.md), evidence (with
   honest KVM residual), NEXT.md.
3. Fresh high-risk review before closure.

## Verification

`cargo test --locked --workspace --test issue_034 -- --nocapture`;
`just check`; `just deps`. Real localhost sockets only; no KVM, no live
AWS; counts/prerequisites in `docs/evidence/034.md`.

## Security Impact

Verification only — hardens the claim chain of the whole AWS arc. Honest
status: signing procedure VERIFIED (#32); capability enforcement VERIFIED
(#33); credential absence VERIFIED on every fixture-observable carrier;
real-guest-resident inspection UNSUPPORTED in this fixture (KVM residual);
live AWS UNKNOWN.

## Rollback

Remove `tests/issue_034.rs`, `docs/evidence/034.md`, plan and wiring. No
core changes; no persistent state.

## Progress

Implemented on `issue-34-credential-exposure-suite` (this session):
`tests/issue_034.rs` (11 tests, real recording upstream fixture, no
trusted-core change), `docs/evidence/034.md`, NEXT.md, justfile/
verification wiring (265/264 tests).

## Outcome

Fresh high-risk review completed; findings and dispositions are in
`docs/evidence/034.md`: the two non-vacuity MEDIUMs (env scan was
token-blind; the refusal battery drove no session-credential refusals, so
the token assertions were vacuous) were resolved with a token-aware env
scan and a dedicated session-credential refusal sub-battery (expired
lease, capability mismatch, fail-only pins) with case-insensitive scans
and SigningAudit surfaces; raw-substring scan limits and the file-carrier
gap are recorded honestly. 11/11 harness tests green; `just check`/
`just deps` green.
