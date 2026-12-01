# Host-side secret-provider boundary plan

## Purpose

Issue #28 (M3 — Secretless Connectors; risk: high, phase: 3): define a minimal
host-side secret-provider boundary for concrete connector needs. Authorize
purpose/destination before obtaining a short-lived host-only credential;
guest cannot select arbitrary reference, provider or account; no credential in
error/log/audit. INV-001/003/005/010/012/013/014; ADR-0001 (composition), ADR-0004.

## Context

Dependencies #22–#27 closed (M3 in progress). #26 (`src/connector.rs`) established
the exact-match HTTP gate and the opaque `CredentialRef`; #27
(`src/decider.rs`) established the versioned fail-closed protocol seam. This
issue adds the **secret-provider boundary** — the stage between a validated
request and an authorized short-lived credential injected at an approved
destination. The whole guest remains untrusted. No KVM prerequisite for the
acceptance harness: host-only Rust, mirroring the #25/#26/#27 pattern.

## Decisions

- **Reuse, don't reinvent (srt-proxy/Secretless contract):** credentials are
  host-owned, obtained only for an authorized purpose/destination by the
  trusted host; never handed to the guest, never logged. The adapter frames,
  validates and redacts — it does not become a secrets vault. The external
  provider (Secretless/Vault-family) stays an external component with explicit
  TCB accounting; the trusted Rust core owns the boundary contract only.
- **Exact match:** the allocation pins reference (#26's `CredentialRef`),
  provider, account, purpose and destination (#26's `Endpoint`); a
  guest-declared request must match exactly. Any deviation denies — the guest
  can never pick which reference, provider, account or endpoint to use.
- **Bounded, strict wire frames:** request/response frames are strict JSON
  (`deny_unknown_fields`), size-bounded, versioned (`v: 1`). The adapter
  constructs the request frame from the validated values — the guest never
  supplies the frame. The response frame must match the allocation byte-for-byte
  on purpose/reference/provider/account/destination; expiry must be positive
  and within the allocation's lifetime; credential bytes carry as hex (bounded,
  decodable). Anything else denies.
- **No credential anywhere but the host-side handle:** the adapter returns a
  `HostCredential` owning the bytes; the audit records purpose, destination,
  provider, account, decision, reason and expiry — never the bytes, never the
  reference, never the payload.
- **Effects counted once per granted credential** — never on denial.

## Implementation Plan

1. `src/secrets.rs` (`#![forbid(unsafe_code)]`): `SecretAllocation`,
   `Purpose`/`Ref` (validated scope tokens), `SecretRequest`, `SecretLease`,
   `HostCredential`, `SecretProvider` (`request_credential` /
   `finalize_credential`), `SecretError`, `DenyClass`, `AuditRecord`, effects
   counter, bounded JSON pack/unpack.
2. `tests/issue_028.rs` harness: happy-path grant with exact-frame inspection;
   purpose/reference/provider/account/destination refusals; response-frame
   refusals (wrong version, wrong kind, unknown fields, unknown destination,
   expiry over/at bound, hex garbage, oversized bytes); redacted audit shape;
   effects counted exactly once on grant; effects zero on every denial.
3. `just check`, `just deps`, harness, evidence doc, NEXT.md.
4. Fresh high/critical-risk review before closure.

## Verification

`cargo test --locked --workspace --test issue_028 -- --nocapture`; `just check`;
`just deps`. No KVM, no network, no fixtures.

## Security Impact

Adds a fail-closed boundary. No live provider runs in this issue; effects are a
counter. Hostcompromise out of scope. Honest status: DECIDED design with
VERIFIED validation semantics; transport/credential-inheritance remains UNKNOWN
(INV-014).

## Rollback

Remove `src/secrets.rs`, `tests/issue_028.rs`, `docs/evidence/028.md` and the
`.agent/plans/host-side-secret-provider.md` reference in `.agent/NEXT.md`. No
authority is established beyond the always-granted default deny; no persistent
state changes.

## Progress

Implementation done on `issue-28-host-side-secret-provider` branch (this
session): `src/secrets.rs` (host-owned allocation, guest-declared request,
strict wire frames, host-side `HostCredential` handle),
`tests/issue_028.rs` (15 tests), no new dependencies (strict JSON reuses the
pinned serde/serde_json), `docs/evidence/028.md` (counts, prerequisites, honest
limits), NEXT.md → #28, justfile/verification.md wired (165/164 tests).

## Outcome

Pending closure: adversarial self-review done (15/15 harness tests green;
`just check`/`just deps` green). Fresh high/critical-risk review is required
before closure.
