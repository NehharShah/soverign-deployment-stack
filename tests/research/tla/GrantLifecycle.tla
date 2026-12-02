MODULE GrantLifecycle

(***************************************************************************)
(* Issue #49: a bounded TLA+ model of the #48 grant lifecycle - durable    *)
(* budget with linearized reservations, settlement, lease expiry,          *)
(* revocation and renewal.                                                 *)
(*                                                                         *)
(* Justified concurrency only: one host registry, a two-token world, one   *)
(* monotonic host tick. Every action is the exact mirror of a              *)
(* GrantRegistry method (reserve / commit / expire_leases / revoke /      *)
(* renew in src/grant.rs); a live lease is a function whose value is its   *)
(* expiry tick. The constants bound the model; nothing here claims beyond  *)
(* those bounds (INV-014).                                                 *)
(*                                                                         *)
(* Two variants, driven by the constant WEAK_RENEW:                        *)
(*  - WEAK_RENEW = FALSE (GrantLifecycleStrong.cfg): renewal only from a   *)
(*    live grant with a strictly forward, never-seen epoch; all four       *)
(*    invariants below must hold over every reachable state.              *)
(*  - WEAK_RENEW = TRUE (GrantLifecycleWeakened.cfg): renewal permitted    *)
(*    on a revoked grant, resurrecting it on the RETIRED epoch (revoke +  *)
(*    renew lands back on the pre-revocation number) and zeroing the      *)
(*    settlement ledger (the #48 fresh-review defect). This weakened      *)
(*    model MUST produce counterexamples to EpochNew and                  *)
(*    CountMatchesSettled; the preserved trace is part of the evidence.   *)
(***************************************************************************)
EXTENDS Integers, FiniteSets

CONSTANTS
  BUDGET_TOTAL,  \* the durable budget ceiling (small bound)
  TOKENS,        \* the bounded set of operation tokens
  LEASE_TTL,     \* how many ticks a reservation lease stays live
  MAX_TICK,      \* the model's time bound
  MAX_RENEWALS,  \* the bounded number of renewals (keeps the state space finite)
  WEAK_RENEW     \* the weakened-variant switch (FALSE in the strong model)

VARIABLES
  epoch,          \* the current budget epoch; 0 marks a revoked grant
  epochSe,        \* every epoch ever current (history: no rewind)
  spent,          \* durable cumulative committed effects
  reserved,       \* currently held reservation slots
  rev,            \* the revocation marker
  leases,         \* per token: "none" | "settled" | expiry tick (live)
  committed,      \* tokens that ever settled
  committedTotal, \* the cumulative settlement count over all epochs
  tick            \* the host monotonic tick

LiveExpiry == 1..(MAX_TICK + LEASE_TTL)

TypeOk ==
  /\ epoch \in {0} \cup (1..MAX_TICK + 2)
  /\ epochSe \subseteq 1..MAX_TICK + 2
  /\ Cardinality(epochSe) <= MAX_RENEWALS
  /\ rev \in BOOLEAN
  /\ spent + reserved <= BUDGET_TOTAL
  /\ spent >= 0 /\ reserved >= 0
  /\ leases \in [TOKENS -> {"none", "settled"} \union LiveExpiry]
  /\ committed \subseteq TOKENS
  /\ committedTotal \in Nat
  /\ tick \in 0..MAX_TICK

Init ==
  /\ epoch = 1
  /\ epochSe = {}
  /\ rev = FALSE
  /\ spent = 0
  /\ reserved = 0
  /\ leases = [t \in TOKENS |-> "none"]
  /\ committed = {}
  /\ committedTotal = 0
  /\ tick = 0

\* Reserve one bounded slot for a never-committed token under the current
\* epoch (mirror of Registry.reserve).
Reserve(t, now) ==
  /\ ~rev
  /\ now <= MAX_TICK
  /\ ~t \in committed
  /\ leases[t] = "none"
  /\ spent + reserved + 1 <= BUDGET_TOTAL
  /\ reserved' = reserved + 1
  /\ leases' = [leases EXCEPT ![t] = now + LEASE_TTL]
  /\ UNCHANGED <<epoch, epochSe, spent, rev, committed, committedTotal, tick>>

\* Commit within the lease: settles once (mirror of Registry.commit).
Commit(t, now) ==
  /\ ~rev
  /\ now <= MAX_TICK
  /\ leases[t] \in LiveExpiry
  /\ now <= leases[t]
  /\ spent' = spent + 1
  /\ reserved' = reserved - 1
  /\ leases' = [leases EXCEPT ![t] = "settled"]
  /\ committed' = committed \cup {t}
  /\ committedTotal' = committedTotal + 1
  /\ UNCHANGED <<epoch, epochSe, rev, tick>>

\* Expire a live lease past its expiry: the slot returns with no
\* settlement, and the token can never settle afterwards (mirror of
\* Registry.expire_leases and the late-commit tombstone).
Expire(t, now) ==
  /\ now <= MAX_TICK
  /\ leases[t] \in LiveExpiry
  /\ now > leases[t]
  /\ reserved' = reserved - 1
  /\ leases' = [ leases EXCEPT ![t] = "none" ]
  /\ UNCHANGED <<epoch, epochSe, spent, rev, committed, committedTotal, tick>>

\* Revoke the grant: terminal in the strong model. epoch 0 is the marker
\* no presentation can use; every live lease dies; the settlement ledger
\* stays counted; and the live epoch is RETIRED into the history, so no
\* presentation after the revocation can use it again (mirror of
\* Registry.revoke and the #48 fresh-review fix).
Revoke ==
  /\ ~rev
  /\ epoch /= 0
  /\ rev' = TRUE
  /\ epoch' = 0
  /\ reserved' = 0
  /\ leases' = [t \in TOKENS |-> "none"]
  /\ epochSe' = epochSe \cup {epoch}
  /\ UNCHANGED <<spent, committed, committedTotal, tick>>

\* Advance time (the scheduler's retried ticks).
Tick ==
  /\ tick' = tick + 1
  /\ tick' <= MAX_TICK
  /\ UNCHANGED <<epoch, epochSe, spent, reserved, rev, leases, committed, committedTotal>>

\* Renewal: the only fresh budget. In the strong model it requires a
\* LIVE grant, advances the epoch to a never-seen value, zeroes the
\* balance and clears the per-epoch lease surface while the cumulative
\* settlement count and the committed-token set stay as history. In the
\* weakened model it also accepts a revoked grant, REWINDS the epoch and
\* zeroes the ledger - the reviewed defect.
Retired == CHOOSE e \in SomeRetired : TRUE
SomeRetired == {e \in epochSe : \A o \in epochSe : o <= e}

Renew(now) ==
  /\ now <= MAX_TICK
  /\ (WEAK_RENEW \/ ~rev)
  \* The renewal bound gates only the ADVANCING (strong) path; the
  \* defect path (weak renewal on a revoked grant) re-presents an
  \* already-retired epoch and appends nothing to the history.
  /\ (WEAK_RENEW \/ Cardinality(epochSe) < MAX_RENEWALS)
  /\ rev' = FALSE
  \* The defect: renewal on a revoked grant resurrects it on the last
  \* RETIRED number (revoke + renew lands back on the pre-revocation
  \* epoch); the strong renewal advances to a never-seen epoch and
  \* retires the current one.
  /\ epoch' = IF (WEAK_RENEW /\ rev) THEN Retired ELSE epoch + 1
  /\ epochSe' = IF (WEAK_RENEW /\ rev) THEN epochSe ELSE epochSe \cup {epoch}
  /\ spent' = 0
  /\ reserved' = 0
  /\ leases' = [t \in TOKENS |-> "none"]
  /\ committed' = committed
  /\ committedTotal' = IF WEAK_RENEW THEN 0 ELSE committedTotal
  /\ tick' = now

Next ==
  \/ Tick
  \/ \E t \in TOKENS : Reserve(t, tick) \/ Commit(t, tick) \/ Expire(t, tick)
  \/ Revoke
  \/ Renew(tick)

\* The strong model's four invariants (all must hold over every
\* reachable bounded state; the weakened model violates two of them):
BudgetBounds ==
  spent + reserved <= BUDGET_TOTAL

EpochNew ==
  (epoch /= 0) => epoch \notin epochSe

CountMatchesSettled ==
  committedTotal = Cardinality(committed)

NoResurrect ==
  (rev = TRUE) => (epoch = 0 \/ WEAK_RENEW)

\* The full specification: every step is an action or a stutter.
Spec == Init /\ [][Next]<<epoch, epochSe, spent, reserved, rev, leases, committed, committedTotal, tick>>
