# Approved credential injection plan

## Purpose

Issue #30 (M3 — Secretless Connectors; risk: critical, phase: 3): add explicit
per-capability credential injection — the broker credential reaches exactly
one approved location (a single host-chosen Authorization header of one
approved capability) and only after connector authorization. Caller
Authorization overrides, query/body sentinels, duplicate headers and alternate
host injection are all refused. INV-001/003/005/010/012/013/014; ADR-0001
(composition), ADR-0004.

## Context

`#26` (`src/connector.rs`) admitted attempts against a `ConnectorSpec` whose
`CredentialRef` names the credential the dispatch layer will use; the injection
location was a fixed constant with no actual injection mechanism. #29 produced
host-held leases carrying credential bytes. #30 adds the missing seam:
`src/injection.rs` — a per-capability `InjectionPlan` (derived from the
approved `ConnectorSpec` plus a host-owned auth scheme) that turns an
**admitted** attempt (`&Lease` — unforgeable proof of authorization; the type
is constructor-private to `connector`) plus host-held credential bytes into an
`OutboundRequest` carrying the credential in exactly one approved header.
Host-only Rust; no KVM, no network, no live provider; same strict-frame
discipline as #27/#28/#29.

## Decisions

- **One plan per capability; plan derives from the spec:** the injection
  location is not caller-chosen input — there is no API to inject anywhere
  but the approved header of the approved endpoint. `InjectionPlan::new`
  captures the spec digest, endpoint, method, path, resource and credential
  reference; `inject` re-validates the attempt against all of them, so a
  lease for a different attempt shape cannot be laundered through the plan.
- **Lease = proof of authorization:** `inject` takes `&Lease` from
  `connector::RestrictedConnector::admit`. `Lease` has private fields and no
  constructor; a compile-fail doctest pins that no fake lease can be built
  (INV-005: injection without authorization refuses).
- **Authorization override refused twice:** at admission (`#26` already
  rejects any guest header outside `accept`/`content-type`, which covers an
  Authorization header) and again at injection (any pre-existing
  case-insensitive `authorization` header denies with
  `CallerAuthorizationOverride` — defense in depth against a lease-holding
  caller swapping header sets).
- **Query/body sentinel refusal:** the credential can only ever leave the
  module inside the one header value. `inject` re-checks that the target
  equals the spec's literal path (any query string is a mismatch → denial
  before the value is built) and refuses if the credential bytes would be
  reflected in the target or in any carried header value
  (`CredentialReflectedInTarget`). There is deliberately no API to append to
  a query or a body at all; `OutboundRequest` is immutable with private
  fields (compile-fail doctest).
- **Duplicate header refusal:** a second credential header is impossible by
  construction (one append); attempts carrying duplicate header names are
  denied at admission (`#26 DuplicateHeaders`) and `inject` re-checks exact
  name/value legality of every carried header.
- **Alternate host refused:** `inject` re-checks host and SNI against the
  approved endpoint (case-insensitive DNS rule, same as `#26`) and refuses
  plaintext (`PlaintextRefused`).
- **No secret in error/log/audit (INV-003/013):** credential bytes exist only
  in the `OutboundRequest` header value; `Debug` redacts the credential
  header to a length marker; audits name service, endpoint, header, decision,
  reason, outcome.

## Implementation Plan

1. Make `connector::valid_header_name`/`valid_header_value` `pub(crate)` so
   the shared header grammar has one rule in one place.
2. `src/injection.rs` (`#![forbid(unsafe_code)]`):
   `InjectionPlan` (from `&ConnectorSpec` + host-owned scheme token),
   `InjectionOutcome`/`InjectionError`/`DenyClass`, `InjectionAudit`
   (redacted), `OutboundRequest` (immutable, redacted `Debug`, no credential
   accessors beyond the dispatch-layer `headers()`), `inject()`.
3. `tests/issue_030.rs` harness: happy-path admitted injection with exact
   header content; inject-without-lease impossible (compile-fail);
   authorization override at admission and at injection; query-sentinel and
   reflection denials; duplicate headers; alternate host and SNI; plaintext
   refused; credential shape refusals; plan/attempt disagreement (method,
   path, resource); redacted debug/audit; no `Clone` and immutable
   `OutboundRequest`.
4. `just check`, `just deps`, wire `tests/issue_030` into justfile
   test-integration, update `docs/verification.md`, evidence, NEXT.md.
5. Fresh critical-risk review before closure.

## Verification

`cargo test --locked --workspace --test issue_030 -- --nocapture`; `just
check`; `just deps`. No KVM, no network, no live provider; counts and
prerequisites in `docs/evidence/030.md`.

## Security Impact

Closes the #26 seam: the credential reference becomes an actual injection
boundary with a single approved location, enforced after authorization and
against host-swap/reflection attacks. Honest status (INV-014): DECLARED
design with VERIFIED injection semantics at the fixture level; the actual
transport dispatch (TLS write, real header framing) remains UNKNOWN.

## Rollback

Remove `src/injection.rs`, `tests/issue_030.rs`, `docs/evidence/030.md`,
`.agent/plans/approved-credential-injection.md`, the NEXT.md reference, the
justfile/verification lines and the two `pub(crate)` visibility edits in
`src/connector.rs`. No authority is established beyond the default deny; no
persistent-state changes.

## Progress

Implemented on `issue-30-approved-credential-injection` (this session):
`src/injection.rs`, `tests/issue_030.rs` (21 tests), `#26` shares the header
grammar via `pub(crate)` and `Lease` now binds the admitting capability's
spec digest, no new dependencies, `docs/evidence/030.md` (counts,
prerequisites, honest limits), NEXT.md → #30, justfile/verification.md
wired (206/205 tests, 28 compile-fail doctests).

## Outcome

Pending closure. Fresh critical-risk review ran; findings and dispositions
are recorded in `docs/evidence/030.md`: the HIGH (cross-capability lease
laundering) was resolved in code by binding the lease to the admitting
capability's spec digest and refusing mismatches; MEDIUMs resolved (port
pinned into the outbound request; multi-injection-per-lease recorded as an
explicit residual with an audit-scope note); the LOW (LeaseExpired class)
resolved. 21/21 harness tests green; `just check`/`just deps` green.
