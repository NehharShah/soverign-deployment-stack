# Declared-versus-enforced comparison plan

## Purpose

Issue #41 (M4 — verification; risk: high, phase: 4): detect an adapter
that supplies **weaker enforcement than the declared authority** — most
notably a semantic-to-network-only downgrade (an `orders.drop`-shaped
semantic capability presented as satisfied by raw TCP access) — with a
concrete wider-authority witness, and classify incomparable pairs as
UNKNOWN rather than equal. INV-001/004/005/011/012/014; ADR-0001,
ADR-0004.

## Context

Dependencies #40 closed (PR #129). The `#38` analyzer produces the
declared graph account; `#37` classifies upstream enforcement. This
issue adds the **comparison layer**: given a declared authority
(semantic — method+path+operation shape per `#26`) and an enforcement
claim from an adapter (semantic, network-only, or unknown), decide the
honest relationship and emit a concrete counterexample witness whenever
a network-only adapter tries to stand in for a semantic capability.

## Decisions

- **Containment direction is the classic lattice (INV-011):**
  - a **semantic** adapter claim can match a semantic declared
    capability when the mechanism covers the same method/path/operation
    (equal enforcement shape);
  - a **network-only** adapter claim (raw TCP access to a host:port)
    refuses to be a witness for any method/path capability: the wider
    authority it actually supplies (all TCP ports/paths on that host)
    is emitted as the **witness** (concrete: host + full port range +
    arbitrary payload), so the downgrade is visible rather than
    silently equivalent (the exact ARCHITECTURE example "`POST
    /v1/payment_intents` must not silently become TCP access to all
    Stripe endpoints");
  - anything incomparable (unknown adapter, unmodeled mechanism)
    returns UNKNOWN — never equality, never a false downgrade.
- **The declared side is byte-exact** (`#26` `ConnectorSpec` semantics:
  method, byte-preserved literal path, TLS-only endpoint). The enforced
  side is a typed claim, not text: `Enforcement::Semantic { method,
  path }` or `Enforcement::NetworkOnly { host, ports }` — no string
  parsing of adapter claims.
- **Witness is concrete and specific**: for a network-only downgrade,
  the witness names the wider authority (host, all-ports, arbitrary
  payload beyond the declared body bound); it is the proof of the
  downgrade claim, not a new semantic grant.
- **No runtime authority** — analysis only; redacted Display
  (INV-013).

## Implementation Plan

1. `src/enforce.rs` (`#![forbid(unsafe_code)]`, no I/O, no deps):
   `DeclaredAuthority` (method, path, resource), `Enforcement`
   (Semantic{method,path}/NetworkOnly{host}/Unknown{reason}),
   `compare()` → `Comparison { Equal } | Downgraded { witness:
   NetworkWitness } | Unknown { reason }`; `NetworkWitness`
   (method/paths lost, ports wide open, payload bound absent — concrete
   fields); compile-fail gates.
2. `tests/issue_041.rs`: semantic↔semantic equal; network-only trying
   to stand in for a POST/path capability → downgraded with a witness
   naming the concrete wider authority; GET-only semantic vs POST
   declared → unknown (incomparable); unknown adapter → unknown;
   redaction.
3. Wire `tests/issue_041` (justfile, verification.md), evidence, NEXT.
4. Fresh high-risk review before closure.

## Verification

`cargo test --locked --workspace --test issue_041 -- --nocapture`;
`just check`; `just deps`. Host-only; counts/prerequisites in
`docs/evidence/041.md`.

## Security Impact

Makes the semantic-to-network-only downgrade detectable and concrete:
the report shows the exact wider authority a network-only adapter would
supply. VERIFIED at fixture level; adapter enforcement per-connector;
live reachability UNKNOWN.

## Rollback

Remove `src/enforce.rs`, `tests/issue_041.rs`, evidence, plan, wiring;
no core or state changes.

## Progress

Implemented on `issue-41-declared-enforced-compare` (this session):
`src/enforce.rs`, `tests/issue_041.rs` (7 tests), NEXT.md, justfile/
verification wiring (322/321 tests).

## Outcome

Pending closure: adversarial self-review done (7/7 harness green).
Fresh high-risk review required before merge.
