---- MODULE GrantOwnership ----

(***************************************************************************)
(* Issue #293: a bounded TLA+ model of MULTI-NODE grant ownership - the    *)
(* coordinated-budget-ownership question ARCHITECTURE.md leaves denied     *)
(* today ("V0 grants are bound to one node; cross-node grant reuse is      *)
(* denied until coordinated budget ownership is designed").                *)
(*                                                                         *)
(* The designed mechanism (ADR 0007), at its smallest: ONE ownership       *)
(* record names the node that owns a grant's admission surface for the     *)
(* CURRENT epoch; reservations live at their owning node as leases;        *)
(* failover is an operator-supervised transfer that ADVANCES the epoch to  *)
(* a never-seen value and fences the new owner behind the old epoch's      *)
(* lease horizon, so every in-flight slot is provably settled-or-returned  *)
(* before any new reserve. Deliberately no consensus service: the          *)
(* ownership record is a single durable plane; its loss FAILS CLOSED (no   *)
(* node self-appoints); in-flight effects of the outgoing epoch may be     *)
(* dropped (denied late at the record) - the fence's documented            *)
(* availability-for-safety trade.                                          *)
(*                                                                         *)
(* Idempotency: a token settles ONCE globally (an at-least-once network    *)
(* retry settles nothing extra). THE accounting identity: settled effects  *)
(* plus every live lease anywhere never exceed the approved budget.        *)
(*                                                                         *)
(* The constants bound the model; no claim extends beyond them (INV-014).  *)
(* Two variants, by WEAK_FENCE:                                            *)
(*  - FALSE (GrantOwnershipStrong.cfg): the fence protects the identity;   *)
(*    every invariant holds over every reachable state.                    *)
(*  - TRUE (GrantOwnershipWeakened.cfg): the transfer appoints the new     *)
(*    owner WITHOUT the epoch advance/fence and admission then checks     *)
(*    only the CURRENT owner's local view - the epoch-blind check that    *)
(*    double-issues one grant's capacity across nodes. The model MUST     *)
(*    produce a BudgetBounds counterexample whose trace is the evidence.  *)
(***************************************************************************)
EXTENDS Integers, FiniteSets

CONSTANTS
  BUDGET_TOTAL,  \* the grant's approved effect budget (small bound)
  TOKENS,        \* the bounded idempotency-token world
  NODES,         \* the bounded node population (two nodes)
  LEASE_TTL,     \* the reservation lease horizon in ticks
  MAX_TICK,      \* the model's time bound
  WEAK_FENCE     \* the weakened-variant switch (FALSE in the strong model)

VARIABLES
  epoch,          \* the current ownership epoch; 0 marks the revoked grant
  epochSe,        \* every epoch ever current (history: no rewind)
  owner,          \* THE node the ownership record appoints (exactly one)
  coordUp,        \* the ownership record is available; FALSE = lost state
  committed,      \* tokens whose effects ever settled (the record's append log)
  leases,         \* [node -> [token -> 0 (none) | 1 (settled) | expiry + 2]]
  leaseEp,        \* [node -> [token -> the epoch a live lease was issued under]]
  fenceTick,      \* -1 = no fence active; else the first tick at which the
                  \*   CURRENT epoch's owner may admit after a transfer
  tick            \* the bounded monotonic tick

LeaseNone == 0
Settled == 1
LiveExpiry == 2..(MAX_TICK + LEASE_TTL + 1)

Fenced == fenceTick > tick
LiveCount(n) == Cardinality({t \in TOKENS : leases[n][t] \in LiveExpiry})
LiveSumAll == Cardinality({t \in TOKENS :
                 \E n \in NODES : leases[n][t] \in LiveExpiry})

TypeOk ==
  /\ epoch \in {0} \cup (1..MAX_TICK + 2)
  /\ epochSe \subseteq 1..MAX_TICK + 2
  /\ owner \in NODES
  /\ coordUp \in BOOLEAN
  /\ committed \subseteq TOKENS
  /\ \A n \in NODES : leases[n] \in [TOKENS -> ({LeaseNone, Settled} \union LiveExpiry)]
  /\ leaseEp \in [NODES -> [TOKENS -> 0..MAX_TICK + 2]]
  /\ \A n \in NODES, t \in TOKENS :
       (leases[n][t] \in LiveExpiry) => leaseEp[n][t] >= 1
  /\ fenceTick \in {-1} \cup 0..(MAX_TICK + LEASE_TTL)
  /\ tick \in 0..MAX_TICK

\* THE accounting identity: settled effects plus every live lease held
\* at ANY node never exceed the independently approved grant budget.
BudgetBounds ==
  Cardinality(committed) + LiveSumAll <= BUDGET_TOTAL

Init ==
  /\ epoch = 1
  /\ epochSe = {}
  /\ owner = CHOOSE n \in NODES : TRUE
  /\ coordUp = TRUE
  /\ committed = {}
  /\ leases = [n \in NODES |-> [t \in TOKENS |-> LeaseNone]]
  /\ leaseEp = [n \in NODES |-> [t \in TOKENS |-> 0]]
  /\ fenceTick = -1
  /\ tick = 0

\* Partition/loss of the ownership record: it stops answering and the
\* pending reservations it was accounting are forgotten (the loss that
\* mandates fail-closed). The append log (committed) survives. Healing
\* advances the epoch behind a fence, so no forgotten reservation is
\* re-derivable; nothing settles while the record is down.
Partitioned ==
  /\ coordUp
  /\ tick' = tick + 1
  /\ tick' <= MAX_TICK
  /\ coordUp' = FALSE
  /\ leases' = [n \in NODES |-> [t \in TOKENS |-> LeaseNone]]
  /\ leaseEp' = [n \in NODES |-> [t \in TOKENS |-> 0]]
  /\ UNCHANGED <<epoch, epochSe, owner, committed, fenceTick>>

Heal ==
  /\ ~coordUp
  /\ epoch > 0
  /\ epoch < MAX_TICK + 2
  /\ coordUp' = TRUE
  /\ epochSe' = epochSe \cup {epoch}
  /\ epoch' = epoch + 1
  /\ fenceTick' = tick + LEASE_TTL
  /\ UNCHANGED <<owner, committed, leases, leaseEp, tick>>

\* Reserve at the CURRENT owner only, grant live, record up, outside any
\* active fence, for a never-committed token, inside THE accounting
\* identity (settled + every live lease anywhere). A NON-owner has NO
\* reserve action (cross-node reuse makes no move at all).
Reserve(n, t) ==
  /\ coordUp
  /\ n = owner
  /\ epoch > 0
  /\ ~Fenced
  /\ ~t \in committed
  /\ leases[n][t] = LeaseNone
  /\ Cardinality(committed)
       + (IF WEAK_FENCE THEN LiveCount(owner) ELSE LiveSumAll) + 1 <= BUDGET_TOTAL
  /\ leases' = [leases EXCEPT ![n][t] = tick + LEASE_TTL]
  /\ leaseEp' = [leaseEp EXCEPT ![n][t] = epoch]
  /\ UNCHANGED <<epoch, epochSe, owner, coordUp, committed, fenceTick, tick>>

\* Commit: the effect settles its token ONCE globally and frees its
\* lease. Nothing settles while the record is down or the grant revoked
\* (the record witnesses settlement as part of its append log).
Commit(n, t) ==
  /\ coordUp
  /\ epoch > 0
  /\ leases[n][t] \in LiveExpiry
  /\ tick <= leases[n][t]
  /\ committed' = committed \cup {t}
  /\ leases' = [leases EXCEPT ![n][t] = Settled]
  /\ UNCHANGED <<epoch, epochSe, owner, coordUp, leaseEp, fenceTick, tick>>

\* Expire a live lease past its horizon: the slot returns unsettled.
Expire(n, t) ==
  /\ leases[n][t] \in LiveExpiry
  /\ tick > leases[n][t]
  /\ leases' = [leases EXCEPT ![n][t] = LeaseNone]
  /\ leaseEp' = [leaseEp EXCEPT ![n][t] = 0]
  /\ UNCHANGED <<epoch, epochSe, owner, coordUp, committed, fenceTick, tick>>

\* Operator-supervised FAILOVER: appoint a different node as the owner.
\* Strong fence: the epoch ADVANCES to a never-seen value, the stale one
\* retires, and the new owner is withheld behind the lease horizon (all
\* in-flight leases of the outgoing epoch expire-return before any new
\* reserve). WEAK_FENCE (the defect): no epoch advance, no fence.
Transfer(n) ==
  /\ coordUp
  /\ epoch > 0
  /\ (WEAK_FENCE \/ epoch < MAX_TICK + 2)
  /\ owner' = n
  /\ fenceTick' = IF WEAK_FENCE THEN -1 ELSE tick + LEASE_TTL
  /\ epoch' = IF WEAK_FENCE THEN epoch ELSE epoch + 1
  /\ epochSe' = IF WEAK_FENCE THEN epochSe ELSE epochSe \cup {epoch}
  /\ UNCHANGED <<coordUp, committed, leases, leaseEp, tick>>

Tick ==
  /\ tick' = tick + 1
  /\ tick' <= MAX_TICK
  /\ UNCHANGED <<epoch, epochSe, owner, coordUp, committed, leases, leaseEp, fenceTick>>

Revoke ==
  /\ coordUp
  /\ epoch /= 0
  /\ epoch' = 0
  /\ epochSe' = epochSe \cup {epoch}
  /\ leases' = [n \in NODES |-> [t \in TOKENS |-> LeaseNone]]
  /\ leaseEp' = [n \in NODES |-> [t \in TOKENS |-> 0]]
  /\ UNCHANGED <<owner, coordUp, committed, fenceTick, tick>>

Next ==
  \/ Tick
  \/ Partitioned
  \/ Heal
  \/ \E n \in NODES, t \in TOKENS : Reserve(n, t) \/ Commit(n, t) \/ Expire(n, t)
  \/ \E n \in NODES \ {owner} : Transfer(n)
  \/ Revoke

\* The strong model's invariants (all hold over every reachable state):
EpochNew ==
  (epoch /= 0) => epoch \notin epochSe

FencedStale ==
  Fenced => \A t \in TOKENS :
    (leases[owner][t] \notin LiveExpiry) \/ (leaseEp[owner][t] < epoch)

LostStateFailsClosed ==
  ~coordUp => \A n \in NODES, t \in TOKENS : leases[n][t] \notin LiveExpiry

Spec == Init /\ [][Next]_<<epoch, epochSe, owner, coordUp, committed,
                           leases, leaseEp, fenceTick, tick>>
====
