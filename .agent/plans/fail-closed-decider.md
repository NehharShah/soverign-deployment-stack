# Fail-closed external decider adapter plan

## Purpose

Issue #27 (M3 — Secretless Connectors; risk: critical, phase: 3): add a versioned
external decider adapter to the trusted core. Reuse or justify departure from
srt-proxy's fail-closed contract; verdict precedes DNS/dial and credential
access; decider timeout, malformed/late response, crash and backpressure never
permit a request. INV-001/002/005/008/009/010/014; ADR-0001 (composition),
ADR-0004 (evidence separation); attack matrix AT-007 (policy failure/decider
crash).

## Context

Dependencies #19–#26 closed (M2 complete; #26 merged as `c8ab78a`). #25
(`src/enforcement.rs`) established the identity-first trusted-core seam with
embedded Cedar evaluation; #26 (`src/connector.rs`) established the exact-match
HTTP gate. This issue adds the **external decider seam** — the versioned
protocol the trusted host speaks to the external policy process, so policy
evaluation can run outside the trusted Rust core. The whole guest remains
untrusted (INV-001). No KVM prerequisite for the acceptance harness: host-only
Rust, mirroring the #25/#26 pattern.

## Decisions

- **Reuse, don't reinvent** (srt-proxy contract): versioned hello, bounded
  frames, per-request allow/deny verdict, verdict-before-dispatch, fail closed
  on lost/timed-out/crashed decider. The trusted core is the adapter seam —
  the Node/Bun srt-proxy executable is **not** added to the trusted Rust core
  (its own deployment, TCB accounting keeps it out of the default Rust path);
  departure is justified by the architecture ("no Go implementation is added to
  the trusted Rust core by default"). The trusted Rust work is the versioned
  framing + fail-closed state machine + redacted audit.
- **Frame format:** strict JSON frames (serde, `deny_unknown_fields`),
  size-bounded (`MAX_FRAME_BYTES`), versioned by `v: 1`. Hello/ack/request/
  verdict are separate frame kinds; kind must match exactly.
- **Version negotiation:** the adapter holds the hello frame; the decider's
  ack is strict-parsed; anything other than version 1 (wrong version, wrong
  kind, unknown fields, garbage) refuses the session permanently (`Refused`) —
  re-negotiation is not allowed (fail closed).
- **Two-phase dispatch (mirrors #26):** `start_request` validates the request
  (bounded operation + structured resource), checks the outstanding bound
  (backpressure — no frame is written), records the deadline and returns the
  lease carrying the request id, the deadline and the bounded frame bytes to
  hand to the external decider. `complete_request(lease, verdict_frame)`
  validates the verdict: deadline (late → `TimedOut`), strict parse
  (`MalformedFrame`), version (`UnsupportedVersion`), kind, id match
  (`MismatchedVerdict`), then allow (`Allowed` — journal incremented once) or
  deny (`Denied`). Leases are consumed by completion; a leaked lease pins the
  slot — fail closed (crash: the host finds the socket gone, never completes →
  subsequent admissions denied with `Backpressure`).
- **All refusals name a `DenyClass`** and emit a redacted audit record (INV-013):
  operation, resource, protocol version, request id, decision, reason and
  outcome — never credential bytes, never guest payloads, never response
  bodies. The sanitized verdict reason (≤128 chars, printable, no CR/LF) is
  included only when present.
- **Effects:** incremented exactly once per allowed verdict, same as #25/#26.
  No dispatch happens before a valid verdict; the adapter has no side channel.

## Implementation Plan

1. `src/decider.rs` (`#![forbid(unsafe_code)]`): `PROTOCOL_VERSION`,
   `DeciderConfig`, bounded JSON pack/unpack for hello/ack/request/verdict,
   `RequestSpec`, `ExternalDecider` (`hello`/`finish_hello`/`start_request`/
   `complete_request`), `RequestLease`, `Decision`, `DeciderError`,
   `DenyClass`, `AuditRecord`, effects journal, state machine
   (`Uninitialized`/`AwaitingHello`/`Negotiated`/`Refused`).
2. `tests/issue_027.rs` harness: hello happy path and ack refusals (wrong
   version, garbage, wrong kind, renegotiation), request validation, happy
   allow/deny, timeout, malformed verdict, wrong-kind verdict, mismatched id,
   backpressure, lease-leak crash, effects counting, redacted audit shape.
3. Run targeted harness + `just check` + `just deps`; record counts in
   `docs/evidence/027.md`; update `.agent/NEXT.md`.
4. Fresh high/critical-risk reviewer pass before closure.

## Verification

`cargo test --locked --workspace --test issue_027 -- --nocapture`; `just check`;
`just deps`. No KVM, no network, no fixtures: required prerequisites are a host
Rust toolchain matching `rust-toolchain.toml` and a network-less host.

## Security Impact

Adds a fail-closed pre-dispatch seam. No socket, no dial and no credential
use happen inside this issue; the frames are bytes the caller hands to the
external decider. Effects are a counter, not DNS/TCP/TLS I/O. The adapter does
not authenticate the external decider process; host-side socket ownership and
attestation of the decider are transport-layer concerns documented as honest
limits (INV-014).

## Rollback

Remove `src/decider.rs`, `tests/issue_027.rs`, `docs/evidence/027.md`, and the
`.agent/plans/fail-closed-decider.md` reference in `.agent/NEXT.md`. No
authority is established in this issue beyond the always-granted default deny;
no persistent state changes.

## Progress

Implementation done on `issue-27-fail-closed-decider` branch (this session):
`src/decider.rs` (versioned framing, fail-closed state machine, lease-pinned
concurrency, redacted audit), `tests/issue_027.rs` (12 tests), Cargo.toml/lock
(no new dependencies — JSON frames reuse the pinned serde/serde_json),
`docs/evidence/027.md` (counts, prerequisites, honest limits), NEXT.md → #27,
justfile/verification.md wired (146/145 tests on Unix).

## Outcome

Pending closure: adversarial self-review done (12/12 harness tests green;
`just check`/`just deps` green). Fresh high/critical-risk review is required
before closure.
