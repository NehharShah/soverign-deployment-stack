# Restricted HTTP capability connector plan

## Purpose

Issue #26 (M2 — Declarative Authority; risk: critical, phase: 3): add a
trusted-core restricted HTTP connector. Allow exact TLS endpoint/method/path/
resource and bound bytes/time/concurrency; reject redirect escape, CONNECT
tunnel, Host/SNI mismatch, duplicate headers and unsupported semantics.
INV-001/003/005/010/012/013/014; ADR-0001 (composition), ADR-0004 (evidence
separation). Attack matrix AT-006 (HTTP parser/DNS deputy) and AT-018
(resource exhaustion) for this issue.

## Context

Dependencies #19–#25 closed (PR #111/#112 merged to `origin/main` `92ac5f3`).
Issue #25 (`src/enforcement.rs`) established the identity-first dispatch seam; this
issue adds the network-boundary semantic enforcer that the host transport
(`crates/transport`) will call later. The guest remains untrusted end to end.
No KVM prerequisite for the acceptance harness: host-only Rust, mirroring the
Issues #25/#24 pattern, with effects as a counter, not DNS/TCP/TLS I/O.

## Decisions

- Trusted-core module `src/connector.rs` (`RestrictedConnector`), host-owned
  spec, pure validation gate; no parser dependency beyond `httparse` for the
  hostile-response side (mirrors `http_fixture.rs`). No live TLS dial, no
  credential injection, no retries — those are transport-layer concerns.
- Spec carries an exact endpoint (DNS hostname + port, TLS-only), one exact
  method, one exact literal path, one semantic resource (namespace/owner/name),
  explicit bounds (request bytes, response bytes, timeout, concurrency) and an
  opaque host-side `CredentialRef`. Spec validation fails closed and rejects
  IP literals, IPv6, trailing dots, numeric-host labels, malformed paths and
  non-positive bounds before any request can be admitted.
- The guest declares an attempt (method, target, scheme, host, SNI, resource,
  body bytes, headers) — never the final request. The host constructs the
  final request; anything the guest declares that disagrees with the spec
  (or an unsupported semantic) denies before any dispatch.
- Strict target rule: literal path starting with `/` only — no absolute-form
  URLs, no query, no fragment, no percent-encoding, no dot segments, no
  double slashes, no control characters. Exact string equality with the spec
  path (byte-for-byte, case-sensitive).
- Host/SNI: both must equal the spec's endpoint host (ASCII case-insensitive,
  DNS semantics). Host must equal SNI (disagreement denies). No other Host
  semantics are accepted.
- Headers: guest-declared headers are validated and discarded, never
  forwarded. Allowed names: `accept`, `content-type` (case-insensitive, at
  most once each). Anything else (transfer-encoding, upgrade, connection,
  content-length, host, authorization, cookie, expect, …) is unsupported and
  denies. Values: no CR/LF, no control bytes, bounded.
- Response validation (at completion, after the simulated upstream exchange):
  exact status match against the spec-approved status, HTTP/1.1 only, strict
  single content-length that matches actual bytes and fits the bound, no
  duplicates, optional single content-type whose media type (token before `;`,
  trimmed, case-insensitive) is allowlisted — parameters are never
  interpreted — no transfer-encoding/upgrade/connection, no trailing bytes, no
  Location header or 3xx status (redirect escape class). Response bytes are
  never trusted; anything that disagrees with the spec contract denies.
- Concurrency: an in-flight lease counter on the connector; admission at the
  bound denies. Leases are consumed by completion; a `complete` after the
  deadline rejects with a timeout class (fail closed).
- Effects: a counter in the connector — incremented once per admitted attempt
  (dispatch), never on denial; response rejection does not double-count —
  mirrors the #25 `SideEffectJournal` honesty rule.
- Audit records are redacted (INV-013): no credential bytes, no credential ref
  id, no payload. They name workload-adjacent identity, method, path, resource,
  spec digest, decision, reason, outcome and the fixed injection location
  (`host-side, at dispatch, for the approved endpoint only`).

## Implementation Plan

1. `src/connector.rs` (`#![forbid(unsafe_code)]`): `Endpoint`, `CredentialRef`,
   `ConnectorSpec` + spec digest, `HttpAttempt`, `RestrictedConnector`
   (`admit` / `complete`), `Lease`, `ConnectorError`, `DenyClass`,
   `ConnectorAudit`, `AuditDecision`, `ConnectorOutcome`, `Scheme`,
   httparse-based response validation. (Resource reuses
   `sovereign::authority::Resource`; there is no separate `ConnectorJournal` —
   the connector owns the effects counter.)
2. `tests/issue_026.rs` harness: positive exact-match admit/complete, spec
   validation rejections, method/CONNECT, path/target, Host/SNI, scheme,
   duplicate/unknown/malformed headers, request-bytes bound, concurrency,
   response redirects/duplicates/status/content-length/trailing bytes,
   timeout, resource mismatch, redacted audit shape, effects-on-denial-zero.
3. Run targeted harness + `just check` + `just deps`; record counts in
   `docs/evidence/026.md`; update `.agent/NEXT.md`.
4. Fresh high/critical-risk reviewer pass before closure (issue closure remains
   after user review and approval).

## Verification

`cargo test --locked --workspace --test issue_026 -- --nocapture`; `just check`;
`just deps`; repository lint. No KVM, no network, no fixtures: required
prerequisites are a host Rust toolchain matching `rust-toolchain.toml` and a
network-less host.

## Security Impact

Adds a fail-closed pre-dispatch seam. No TLS dial, no credential injection and
no effects occur in this issue; the connector validates semantic shape only
(the transport/crate crate still performs actual I/O later). Honest status:
parts of the HTTP contract remain UNKNOWN here (no byte-level request parsing,
no TLS identity verification — those are transport-layer work). The audit
names the host-side injection location; the credential ref never appears in
output.

## Rollback

Remove `src/connector.rs`, `tests/issue_026.rs`, `docs/evidence/026.md`, and
the `.agent/plans/restricted-http-connector.md` reference in `.agent/NEXT.md`.
No authority is established in this issue beyond the always-granted default
deny; no persistent state changes.

## Progress

Implementation done on `issue-26-restricted-http-connector` branch (this
session): `src/connector.rs` (restricted connector, two-phase admit/complete),
`tests/issue_026.rs` (34 tests), Cargo.toml/lock (httparse pin),
`docs/evidence/026.md` (counts, prerequisites, honest limits), NEXT.md → #26.
`just check` / `just deps` green locally.

## Outcome

Pending closure: PR #115 review findings addressed on this branch (justfile
test-integration gains `--test issue_026`, verification.md 134/133, content-type
rule — media type only, parameters never interpreted — shared shape helper
for constructor/admission, case-insensitive CONNECT refusal, debug-asserted
in-flight decrement, 300-subcase exact-error assertion, content-type parameter
tests; 34/34 harness tests green; evidence doc updated). Adversarial self-review
done (two findings fixed: `Lease: Clone` removed to prevent double-completion,
trailing-bytes test added). Fresh high/critical-risk review is required before
closure. CI note: three consecutive runs fail in ~2s on all required jobs with
no runner assigned (infra; no steps, no logs) — not a test failure; local
gates are green.
