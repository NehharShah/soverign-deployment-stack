# HTTP confused-deputy adversarial harness plan

## Purpose

Issue #31 (M3 — Secretless Connectors; risk: critical, phase: 3): add the
HTTP confused-deputy adversarial harness — real controlled upstream fixtures
(actual TCP servers with effect counters) driving the #26 admission,
response-validation and #30 injection gates against the attack classes the
architecture names: redirect escape, reflection, ambiguous request parsing,
encoded paths, IPv6, DNS rebinding, callback exfiltration and credential
recovery/storage retrieval. INV-001/004/005/011/012/014; ADR-0001,
ADR-0004.

## Context

The trusted core (#26 gate + #30 injection) performs no I/O by design; the
transport layer owns TLS and real dialing. #31 is a **verification** issue:
the harness supplies the hostile outside world with real sockets and counts
upstream effects, proving the gates refuse every listed deputy-confusion
path *before* any connection (effect counter stays flat) and that a
permitted, credentialed request reaches exactly the approved target shape
exactly once. Host-only Rust `std` TCP fixtures (no new dependencies; TLS
crypto remains a transport concern the gates explicitly do not claim).

## Decisions

- **Real socket fixtures with effect counters:** the harness binds
  127.0.0.1:0, records every accepted connection, request line and header,
  and serves scripted hostile responses. Upstream effect deltas are asserted
  per attack: denied gates must produce **zero** connections; the single
  permitted dispatch must produce **exactly one** connection and the
  credential must appear exactly in the approved header position.
- **Denied vs explicitly unsupported:** gates deny network-shaped attacks
  (redirect, reflection, smuggling framing, encoded paths, IPv6 literals,
  callback/beacon carriers) with named classes and zero effects.
  DNS rebinding (the connector never resolves: real resolution is transport
  work) and credential storage retrieval (no retention API exists) are
  asserted as **structurally unsupported** at the trust boundary — the
  harness demonstrates no resolver and no storage exists to confuse, and
  documents that honestly (INV-014) rather than claiming enforcement the
  gates do not perform.
- **Predator-vs-deputy framing:** every attack composes the untrusted guest
  attempt (or the untrusted upstream response) against an admitted/genuine
  authority context; the harness checks that the *authority context* (spec,
  plan, counters) is never broadened or consumed by the attack.
- **No trusted-core changes:** the harness uses the public APIs only
  (`RestrictedConnector::admit`/`complete`, `InjectionPlan::inject`); any
  successful attack becomes a fix in the core, not in the harness.

## Implementation Plan

1. `tests/issue_031.rs` harness:
   - fixture: `UpstreamFixture` (listener thread, `Arc<AtomicUsize>`
     connections/requests counters, recorded `RequestLog` (method, target,
     headers), scripted response, `dispatch()` helper writing the credentialed
     `OutboundRequest` as bytes and reading the response back);
   - attacks with per-case effect-counter assertions: encoded paths
     (percent-encoding, dot segments, `//`, backslash, absolute-form) and
     IPv6 literal hosts (`::1`, `[::1]`) — construction/admission denials,
     zero effects; alternate-host callback beacons; Authorization-override
     and duplicate-header frames pre-dispatch; permitted baseline flow with
     real credentials and exact fixture-recorded bytes; hostile upstream
     responses — 302 redirect escape, reflected credential body, request
     smuggling framing (missing/duplicate content-length, transfer-encoding,
     upgrade, connection headers), callback Location/Link carriers,
     credential storage retrieval — each one effect (the response existed),
     never a second connection (no follow/refetch), complete() outcome
     asserted (`Completed` with honest no-retention assertion, or the named
     `Rejected` class);
   - rebinding/recovery: assertions that no path exists from gate data to a
     second dial or persisted credential (structural checks + invariant doc).
2. Evidence `docs/evidence/031.md` with per-classification status (gates
   VERIFIED via fixture; TLS/crypto, real DNS resolution, cache/storage
   retrieval paths: explicitly UNSUPPORTED/UNKNOWN at this boundary),
   executed counts, prerequisites.
3. Wire `tests/issue_031` into justfile `test-integration`, update
   `docs/verification.md`, `.agent/NEXT.md`.
4. Fresh critical-risk review before closure.

## Verification

`cargo test --locked --workspace --test issue_031 -- --nocapture`; `just
check`; `just deps`. Real localhost sockets (no external network, no KVM,
no live TLS); counts and prerequisites in `docs/evidence/031.md`.

## Security Impact

Strengthens verification evidence for the existing gates (no core changes).
Honest status: the listed deputy-confusion classes are VERIFIED denied or
UNSUPPORTED at the trust-boundary fixture level; TLS/DNS runtime properties
remain transport concerns and stay UNKNOWN (INV-014).

## Rollback

Remove `tests/issue_031.rs`, `docs/evidence/031.md`,
`.agent/plans/confused-deputy-harness.md`, the NEXT.md reference and the
justfile/verification lines. No core or authority changes to roll back; no
persistent state.

## Progress

Implemented on `issue-31-confused-deputy-harness` (this session):
`tests/issue_031.rs` (10 tests, real localhost TCP fixtures with effect
counters, no trusted-core changes and no new dependencies),
`docs/evidence/031.md`, NEXT.md → #31, justfile/verification.md wired
(216/215 tests).

## Outcome

Pending closure: adversarial self-review done (10/10 harness tests green).
Fresh critical-risk review required before merge.
