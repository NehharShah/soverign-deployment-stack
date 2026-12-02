# PostgreSQL compatibility connector plan

## Purpose

Issue #35 (M3 — Secretless Connectors; risk: high, phase: 3): add the
PostgreSQL compatibility **connector fixture** — ordinary database clients
speak the familiar local endpoint against a host-owned bridge; the host
authenticates upstream with host-held credentials; the guest never sees a
password, cannot override target/role, cannot negotiate an authentication
downgrade, and a connector outage denies (INV-001/003/005/010/012/013/014;
ADR-0001, ADR-0004).

## Context

Dependencies #28 and #25 closed. Same series/shape as #31–#34
(verification/connector-fixture, host-only, strict bounded wire frames, no
trusted-core socket work, real loopback fixture stands in for both the
client and the upstream server).

## Decisions

- **`src/pgbridge.rs` (`#![forbid(unsafe_code)]`, no I/O):** a
  capability-narrowed Postgres protocol gate producing/consuming bounded
  message frames. The host owns the approval — upstream endpoint, database,
  role, and the wire protocol version (3.0 only) — via `PgCapability`
  (constructor-pinned like #30/#32/#33).
- **Guest startup gate:** the guest's `StartupMessage` (protocol 3.0) is
  parsed strictly: parameter whitelist of **exactly** `user` and `database`
  (any other key or value denies — the guest cannot pick target/role);
  values must byte-match the approval (`RolePin`/`DatabasePin`
  refusals). `SSLRequest` and non-3.0 protocols refuse outright
  (`ProtocolRefused`).
- **Host-side upstream authentication:** the bridge builds the upstream
  `StartupMessage` itself (approved role/database) from the plan, never
  from guest data. The upstream's authentication request is classified:
  only SASL with `SCRAM-SHA-256` in the mechanism list is accepted; a
  plaintext-password or MD5 request refuses (`DowngradeRefused`) — no
  fallback. `ErrorResponse` denies (`UpstreamDenied`); any failure to reach
  the upstream denies (`UpstreamUnavailable`) — no retry, no substitute.
- **No upstream secret in guest surfaces:** the guest-facing response frame
  is built from non-secret facts only (AuthenticationOk + ParameterStatus
  of the *approved* db/role + ReadyForQuery); upstream password bytes are
  never in any guest frame, audit, or error text (INV-003/013).
- **Capability-bound authorization:** `authorize` requires the same
  `Lease`+spec-digest binding discipline as #30/#32/#33 — expired lease or
  wrong connector capability refuses before any frame is emitted.
- Real loopback fixtures serve as the upstream server (record wire bytes =
  effect counters) and the guest client; no live PostgreSQL, no KVM.

## Implementation Plan

1. `src/pgbridge.rs`: `PgCapability` (from `&ConnectorSpec`-aligned fields:
   upstream endpoint, database, role — plus `Lease`-based authorization),
   frame builders/parsers (u32 BE length-prefixed, strict, bounded),
   `PgError`/`DenyClass`, `PgBridge::authorize(...) -> Outcome`
   (`Authorized { upstream_frame } | Denied`), `classify_upstream(...)`
   (SASL-only gate), `guest_welcome_frame(...)`, fail-only
   `clear_text_fallback` pins; wire-grammar constants (version 196608,
   SSLRequest magic 80877103).
2. `tests/issue_035.rs`: real upstream fixture (records wire bytes,
   scripts AuthenticationSASL/MD5/ErrorResponse/connection-drop); happy
   startup → exact-role/database gate → SASL upstream → welcome frame with
   no secret; role/database override; SSLRequest and protocol refuse;
   MD5/cleartext refuse; upstream ErrorResponse and outage refuse with
   named classes and no fallback; capability/expiry/lease battery; audit
   redaction; effect counters (0 for denials, 1 for a permitted exchange).
3. Wire `tests/issue_035` (justfile, verification.md), evidence, NEXT.md.
4. Fresh high-risk review before closure.

## Verification

`cargo test --locked --workspace --test issue_035 -- --nocapture`;
`just check`; `just deps`. Loopback TCP only; no KVM, no live PostgreSQL;
counts/prerequisites in `docs/evidence/035.md`.

## Security Impact

Adds the Postgres connector boundary. Honest status (INV-014): capability
and frame validation VERIFIED at the fixture level; signing/auth math
(single oauth-less SCRAM relay) — the harness drives the gate around a
recorded genuine SCRAM-solicitation frame; live PostgreSQL behavior and
full SCRAM exchange are UNKNOWN; cleartext-password/MD5 upstream flows are
UNSUPPORTED.

## Rollback

Remove `src/pgbridge.rs`, `tests/issue_035.rs`, `docs/evidence/035.md`,
plan, wiring; no core or state changes.

## Progress

Implemented on `issue-35-postgres-connector` (this session): `src/pgbridge.rs`,
`tests/issue_035.rs` (9 tests, real recording upstream fixture), NEXT.md,
justfile/verification wiring (274/273 tests).

## Outcome

Fresh high-risk review completed; findings and dispositions are in
`docs/evidence/035.md`: the MEDIUM classify-upstream panic on short 'R'
frames (and ignored declared lengths) was fixed with bounded reads and
regression tests; LOWs resolved (whole-token mechanism scan with the
channel-binding verdict, duplicate-key refusal, stale name-length check,
phantom doc reference, exact-class assertions, GSSENC/CancelRequest
coverage, honest outage scoping). 9/9 harness tests green; `just check`/
`just deps` green.
