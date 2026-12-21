# Vault scoped credential leases plan

## Purpose

Issue #29 (M3 — Secretless Connectors; risk: high, phase: 3): add a Vault-backed
temporary credential fixture — a scoped, short-lived Vault-style lease the
trusted host obtains for an approved purpose/destination only. Demonstrate
renewal/revocation; refuse Vault outage, expired lease, wrong role/path and any
broad fallback. No credential/lease material is ever delivered to the guest.
INV-001/003/005/010/012/013/014; ADR-0001 (composition), ADR-0004.

## Context

Dependency #28 is closed (PR #117 merged): `src/secrets.rs` defines the
host-side secret-provider boundary (`SecretAllocation`, guest-declared
`SecretRequest`, `ScopeRef`, two-phase dispatch, redacted audit, `Outcome`
vocabulary). #29 adds the Vault-style lease lifecycle **on top of that
boundary**: the lease is host-only, wired to an approved secret allocation plus
a Vault mount/role the host owns. The whole guest remains untrusted. No live
Vault, no KVM, no network — host-only Rust, mirroring the #27/#28 harness
pattern (strict versioned JSON frames, no I/O in the trusted module).

## Decisions

- **Compose, don't fork (#28):** the Vault role config is built from a
  validated `#28 SecretAllocation` (provider/account/destination/reference) plus
  host-owned `mount` and `role` scope tokens and TTL bounds. The guest can
  never choose reference, provider, account, destination, mount, role or any
  TTL bound.
- **Exact match (INV-010/012):** the guest-declared request must match the
  approved mount/role/purpose/reference/destination exactly; the Vault response
  frame must also name the same mount/role/purpose/reference. Any deviation
  denies before any grant.
- **Fail-closed lease lifecycle (INV-005):** `acquire` → `renew` → `revoke`.
  Renewal extends expiry in place but never past `issued_at + max_ttl`; a
  response claiming more is refused (`UnboundedTtl`); a non-renewable lease
  refuses renewal; an expired lease refuses renewal (`LeaseExpired`); revocation
  is consumed-and-recorded — the broker keeps revoked lease ids and fails closed
  on any later renewal trying to reuse one. No cached/broad fallback credential
  exists anywhere in the module.
- **Vault failure mapping (INV-005/012):** strict error frames
  (`unavailable`/`denied`/`notfound`) deny with a named class; the module never
  retries internally and never substitutes a different credential on failure.
  Nothing poisons the broker: a later valid acquire still succeeds.
- **No secret in error/log/audit (INV-003/013):** lease-id bytes live only in
  the host-side `VaultLease` handle (Debug prints counts/flags, never bytes);
  the renewal frame *to Vault* carries the lease id (Vault's own handle), but
  audits name purpose/mount/role/destination/decision/reason/outcome only.
- **Effects counted once per real lifecycle event:** `grants`, `renewals`,
  `revocations` — never incremented on denial; `vault_dispatches` counts
  request frames handed out.

## Implementation Plan

1. `src/vault.rs` (`#![forbid(unsafe_code)]`): `VaultRoleConfig`,
   `MountPath`, `VaultLeaseRequest`, `VaultLease`, `VaultLeaseBroker`
   (`begin_acquire` / `complete_acquire` / `renew` / `revoke`), strict JSON
   wire frames (request, lease response, renewal response, error response;
   `deny_unknown_fields`, versioned, size-bounded), `VaultError`/`DenyClass`/
   `Outcome`/`VaultAudit`, counters, injected `now: Instant` clock for exact
   expiry tests.
2. `tests/issue_029.rs` harness: config fail-closed; happy acquire with frame
   inspection; per-field guest mismatches; response-frame refusals (version,
   kind, mount/role/purpose/reference mismatch, TTL zero/over-bound, lease id
   hex/size); outage (`unavailable`/`denied`/`notfound` frames; no fallback, no
   poisoning); expired lease; renewal within/over budget; non-renewable;
   revocation and revoked-id fail-closed; redacted debug/audit; effects
   counted once per event.
3. `just check`, `just deps`, wire `tests/issue_029` into justfile
   test-integration, update docs/verification.md, evidence, NEXT.md.
4. Fresh high-risk review before closure.

## Verification

`cargo test --locked --workspace --test issue_029 -- --nocapture`; `just check`;
`just deps`. No KVM, no network, no live Vault; counts and prerequisites in
`docs/evidence/029.md`.

## Security Impact

Adds a lease-lifecycle boundary with fail-closed error handling. No live Vault
runs; frames are bytes the caller hands to the provider. Honest status
(INV-014): DECLARED design with VERIFIED validation/lifecycle semantics at the
fixture level; a live Vault's durability, lease storage and revoke-on-lost-state
behavior remain UNKNOWN; real transport remains UNKNOWN.

## Rollback

Remove `src/vault.rs`, `tests/issue_029.rs`, `docs/evidence/029.md`,
`.agent/plans/vault-credential-leases.md` and the NEXT.md reference, and revert
the justfile/verification doc lines. No authority is established beyond the
default deny; no persistent-state changes.

## Progress

Implemented on `issue-29-vault-credential-leases` (this session): `src/vault.rs`,
`tests/issue_029.rs` (20 tests), no new dependencies (strict JSON reuses the
pinned serde/serde_json), `docs/evidence/029.md` (counts, prerequisites,
honest limits), NEXT.md → #29, justfile/verification.md wired
(185/184 tests, 26 compile-fail doctests).

## Outcome

Pending closure. Fresh high-risk review ran; its findings and dispositions
are recorded in `docs/evidence/029.md`: the HIGH (local-only revocation
without an upstream revoke frame) was resolved by making revocation a
dispatched, validated lifecycle step; LOWs (live-id set with `LeaseIdInUse`,
exact-class assertions, renew-side negative coverage, evidence wording) are
resolved. 20/20 harness tests green; `just check`/`just deps` green.
