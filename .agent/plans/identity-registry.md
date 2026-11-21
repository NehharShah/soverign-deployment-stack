# Trusted workload identity binding plan

## Purpose

Implement issue #23 (M2 — Declarative Authority) from main `a87003d` after PR #109
merged: the host-side instance registry that derives workload identity from approved
host facts and a generation, so a hostile guest cannot obtain another workload's
permissions by supplying an identity string or reusing a transport identifier
(INV-010). Invariants: INV-001 (guest compromise assumed; identity strings are
attacker-controlled), INV-003 (no ambient credentials in the binding), INV-005
(every lookup failure denies), INV-010 (identity from trusted host state only),
INV-012 (integration must not inflate identity), INV-013 (denials name the identity,
instance and reason), INV-014 (states recorded honestly).

## Context

Blockers #14 and #20 are closed. `crates/transport/src/endpoint.rs` already enforces
per-connection binding (`Binding::for_process`: principal/CID from host launch, PID/
UID/birth from kernel peer facts — "Claimed CID/principal never select it"). What is
missing, per ARCHITECTURE's instance record, is the **launch-registry mapping**:
opaque instance ID + generation bound to the approved facts, artifact and policy
digests, endpoint ownership — and the replacement/revocation lifecycle that makes
stale CIDs and old generations unusable. This issue adds that registry to the trusted
core; it composes with, but does not replace, the transport Binding (the future
gateway issues wire them together).

## Decisions

- **Identity is derived, never presented (INV-010, structural):** the authorization
  API takes only host-observed facts (CID, PID, UID — the same unforgeable kernel
  credentials the endpoint layer uses). There is no code path where a caller or
  guest supplies a principal name and receives authority; the principal is looked
  up from the facts. A spoofed guest ID is structurally impossible rather than
  merely checked.
- **Records come only from the registry:** `InstanceRecord` has private fields and
  one constructor path (`launch`/`replace`), so no record exists that the registry
  did not bind to approved facts (compile-fail doctest). Approved facts at launch
  carry the principal, artifact digest and accepted policy digest (#22's compiler
  digest) — the record binds them at launch and they are immutable; digest fields
  are binding metadata for the future gateway, not runtime authority here.
- **Generation and lifecycle:** generations are monotonic per workload; `replace`
  revokes the old record (stale) and issues the next generation; `revoke` removes
  authority; CID reuse by a later instance is allowed (host resource reuse) but
  only the current generation's facts authorize — old PID facts and old
  generations deny, always, even if facts collide.
- **Denial reasons are structured (INV-013):** `IdentityError` variants name the
  failure class (unknown instance, superseded generation, endpoint mismatch,
  revoked instance) without echoing guest-controlled strings.
- **Opaque instance IDs:** registry-local counters with no external meaning; they
  are handles, never credentials.
- Host-only Rust in the trusted core (`src/identity.rs`); no KVM, socket or guest
  code in this issue. The registry is pure data + rules; the acceptance corpus
  simulates launches, replacements and connection attempts. Runtime wiring belongs
  to the gateway issues.

## Trusted and untrusted inputs

Untrusted: any guest-originated string (principal claims, CIDs presented in frames)
— the registry never consumes them. Trusted: the facts the host launcher observes
(peer credentials at launch/connection) and the approval record (principal, digests)
accepted by the operator pipeline.

## Progress

Branched `issue-23-workload-identity` from `origin/main` at `a87003d`. Read the issue,
ARCHITECTURE's instance record, the transport `Binding`, and the #22 compiler digest.
Implemented `src/identity.rs` (facts-only authorization, private records, monotonic
generations, precise stale/revoked denials, collision refusal, approval validation)
and the 15-test suite `tests/issue_023.rs`; wired `just test-integration`, verification
counts (75/74 integration; 17 doctests) and `docs/evidence/023.md`. Local: required
command 15/15, `just check` green, `just deps` green.

## Discoveries

Two development iterations improved the design before commit: (1) generations must be
monotonic per workload for the registry's LIFETIME — a relaunch after revocation takes
the next generation, never a reset (rollback epochs must not go backward); my first
test asserted the wrong semantics and the fix went into the semantics, not the test.
(2) Superseded and revoked records should stay reachable through the facts map so
reconnects get their precise denial reason (`SupersededInstance`/`RevokedInstance`)
instead of a bare `UnknownInstance` (INV-013); keeping them reachable required the
launch collision check to tolerate stale records and the replacement collision check
to exempt the record being superseded — same-facts replacement rebinds atomically, and
a failed replacement leaves the old record untouched.

## Implementation Plan

1. `src/identity.rs`: `HostFacts`, `LaunchApproval`, `InstanceRecord` (private),
   `InstanceRegistry` with `launch`/`replace`/`revoke`/`authorize`, structured
   `IdentityError`, compile-fail doctest; wire into `lib.rs`.
2. `tests/issue_023.rs`: the acceptance corpus — normal launch/authorize; spoofed
   guest ID (no presentation path exists: facts always resolve to the registered
   principal, never another); endpoint substitution (wrong PID/UID denies);
   old-CID reconnect after replacement denies; generation supersession; CID reuse
   by a new instance authorizes only the new facts; cross-instance facts never
   authorize as another workload; revoked instances deny; digest immutability;
   monotonic generations; denial reasons; determinism.
3. Wire `--test issue_023` into `just test-integration`; verification counts;
   `docs/evidence/023.md` with executed counts; `NEXT.md`.

## Verification

`just check`, `just deps`, and the required command
`cargo test --locked --workspace --test issue_023 -- --nocapture` — host-only Rust,
no KVM, hardware or network claimed. Any authorization of stale facts, any
presentation-based identity path, or any unexplained denial is FAILED, never a
warning.

## Security Impact

The registry is the identity root the gateway will consult; a flaw here would let a
compromised guest inherit another workload's authority. The core risk — presented
identity — is designed out structurally (facts-only lookup). Nothing here grants
runtime authority yet: the registry is declaration/lifecycle machinery, and its
records bind digests for later use.

## Rollback

Pure in-memory data structures; reverting the commit removes the registry. No
persistent state, no sockets, no guests.

## Outcome

In progress.
