# ADR-0007: Multi-node grant ownership by fenced single-writer transfer

Status: accepted DESIGN (a bounded model, not an implementation). Date: 2026-12-27. Issue: 293. Invariants: INV-001/005/006/007/011/012/014/015. Supersedes nothing; refines the V0 one-node binding of ADR-0004/ARCHITECTURE.md (cross-node reuse remains denied at the runtime).

## Decision

When grant ownership spans more than one node, the coordination mechanism is the SMALLEST one that preserves the invariants; it is deliberately NOT a distributed consensus service:

1. **There is exactly ONE ownership record** for a grant's budget accounting, and it appoints exactly one node as the OWNER per epoch. A non-owner has no reserve action at all; "cross-node reuse" makes no move (this is the current V0 denial, kept until the record exists).
2. **Reservations live at the owning node as leases**, bounded in time (LEASE_TTL past their issue tick). The accounting identity is: settled effects + every live lease at ANY node <= the independently approved BUDGET_TOTAL. Duplicate/retry admissions carry idempotency tokens, and a token settles exactly once globally.
3. **Failover is an operator-supervised transfer**, never automatic. A transfer ADVANCES the epoch to a never-seen value (the stale epoch is retired - the same no-rewind discipline as ADR-0004 revocation/renewal) and FENCES the new owner behind the outgoing lease horizon: the new owner cannot reserve until every in-flight lease of the outgoing epoch has provably settled or expired. The fence purchases safety with availability: in-flight effects granted just before the failover may be DROPPED (denied late at the record) rather than permitted to land in the new epoch's budget unaccounted.
4. **Loss of the ownership record fails closed.** A node that loses contact with the record cannot self-appoint, cannot re-derive its reservations, and admits nothing. Insert-only settlement history (the append log of committed tokens) survives the loss; pending reservations are forgotten. Recovery advances the epoch behind the same fence, so nothing forgotten is re-derivable.

## Ownership, leases, in-flight effects, failure assumptions

- Budget authority belongs to the deployment grant (ADR-0004); the ownership record migrates WHO may admit it, never WHAT it authorizes. Transfers never widen the ceiling, the policy tuple, or the identity configuration.
- In-flight effects are exact: a lease granted before revocation/transfer/loss either settles ONCE inside its lease horizon against the record, or expires uncounted. A settlement presented after its horizon is denied (the late-commit tombstone of ADR-0004's model carries over). Revocation kills every live lease immediately; recovery after revocation requires a fresh renewal - there is no resurrection (the defusing of the #48 defect).
- The model assumes: crash-recovery with a durable record; no Byzantine nodes; bounded clock skew expressed as a single monotonic tick for all nodes (a synchronized-time assumption, disclosed - not a proof of physical-clock safety); at-least-once delivery of submissions with idempotent tokens.
- The bounded model does NOT cover: simultaneous loss of the record AND a diverging node-local budget ledger; a malicious operator invoking transfer in a way that abandons settlements... those remain UNKNOWN; bounded model checking of these bounds is not a universal proof of distributed safety.

## Evidence and bounds

`tests/research/tla/GrantOwnership.tla` (bounded: BUDGET_TOTAL = 1, 2 tokens, 2 nodes, LEASE_TTL = 2, MAX_TICK = 4), run by TLC in CI (`scripts/research/run_tla.py`, both variants) and mirrored offline by `tests/research/test_grant_ownership_model.py`:

- Strong variant: the accounting identity, epoch no-rewind, fence-withholding, idempotent settlement and lost-state-fails-closed hold over EVERY reachable bounded state.
- Weakened variant (an unfenced transfer with an epoch-blind local admission check): a 3-step double-spend counterexample (`Reserve` at one node, `Transfer`, `Reserve` at the other), preserved as the recorded evidence that the FENCE IS the load-bearing mechanism - removing it re-enables the authority inflation the model exists to rule out.

## Consequences

- The runtime stays as-is: cross-node grant reuse remains DENIED (V0). Implementing ownership transfer above would be a runtime change needing its own acceptance gates; this ADR only designs and bounds it.
- A Rust conformance prototype is deliberately NOT produced yet: the model shows the fence and the epoch advance are the entire mechanism, and the existing `NodeDeployGate`/grant registry already enforce the single-node floor; a prototype without the coordination record would prove nothing about transfer and could be confused with implemented support.
- Availability/safety trade documented: without the record or inside the fence, admission is unavailable by design; operators choose failover explicitly, accepting the drop of in-flight effects.
