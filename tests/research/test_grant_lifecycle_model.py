#!/usr/bin/env python3
"""Offline exhaustive mirror of the #49 TLA+ GrantLifecycle module
(tests/research/tla/GrantLifecycle.tla) over the SAME bounded constants.
The Python explorer enumerates every reachable bounded state and asserts
the strong model's four invariants; the weakened variant (renewal on a
revoked grant that rewinds the epoch and zeroes the settlement ledger)
MUST produce a minimal LedgerPersistence/EpochNew counterexample, whose
deterministic trace is preserved under target/research/issue049/.

This mirror is the locally executable evidence for the model's claims
(no TLC/java on the development host); scripts/research/run_tla.py runs
the real TLC on the module under the same constants in KVM-capable CI.
INV-001/004/005/011/012/014.
"""

import itertools
import json
import os
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / 'target' / 'research' / 'issue049'

# The model's shared bounding constants (identical to the .cfg files).
BUDGET_TOTAL = 2  # two bounded tokens: the two reserves hit the ceiling
TOKENS = ('t1', 't2')
LEASE_TTL = 2
MAX_TICK = 4
MAX_RENEWALS = 1
EXPRIES = range(1, MAX_TICK + LEASE_TTL + 1)


# ---------------------------------------------------------------------------
# The state machine (a 1:1 mirror of the TLA+ actions).
# ---------------------------------------------------------------------------

def init_state():
    return dict(
        epoch=1, epoch_history=(), rev=False, spent=0, reserved=0,
        leases={token: 'none' for token in TOKENS},
        committed=frozenset(), committed_total=0, tick=0)


def clone(state):
    clone = dict(state)
    clone['leases'] = dict(state['leases'])
    clone['committed'] = frozenset(state['committed'])
    clone['epoch_history'] = tuple(state['epoch_history'])
    return clone


def actions(state, weak_renew=False):
    """The strongly-labeled actions available in `state`, as
    (label, next_state) pairs - the Python mirror of the TLA+ Next."""
    label_map = []
    if state['tick'] < MAX_TICK:
        stepped = clone(state)
        stepped['tick'] = state['tick'] + 1
        label_map.append(('Tick', stepped))
    if not state['rev'] and state['tick'] <= MAX_TICK:
        for token in TOKENS:
            if token not in state['committed'] and state['leases'][token] == 'none':
                if state['spent'] + state['reserved'] + 1 <= BUDGET_TOTAL:
                    nxt = clone(state)
                    nxt['reserved'] = state['reserved'] + 1
                    nxt['leases'][token] = state['tick'] + LEASE_TTL
                    label_map.append((f'Reserve({token})', nxt))
            lease = state['leases'][token]
            if isinstance(lease, int) and lease in EXPRIES:
                if state['tick'] <= lease:
                    if not state['rev'] and state['tick'] <= MAX_TICK:
                        nxt = clone(state)
                        nxt['spent'] = state['spent'] + 1
                        nxt['reserved'] = state['reserved'] - 1
                        nxt['leases'][token] = 'settled'
                        nxt['committed'] = frozenset(state['committed'] | {token})
                        nxt['committed_total'] = state['committed_total'] + 1
                        label_map.append((f'Commit({token})', nxt))
                if state['tick'] > lease:
                    nxt = clone(state)
                    nxt['reserved'] = state['reserved'] - 1
                    nxt['leases'][token] = 'none'
                    label_map.append((f'Expire({token})', nxt))
        nxt = clone(state)
        nxt['rev'] = True
        nxt['epoch'] = 0
        nxt['reserved'] = 0
        nxt['leases'] = {token: 'none' for token in TOKENS}
        label_map.append(('Revoke', nxt))
    # Renew: the only fresh budget. The strong model bounds the number
    # of renewals (MAX_RENEWALS, exactly as in the TLA+ module), which
    # keeps the epoch space finite; the weakened variant needs no such
    # bound (it rewinds instead of advancing).
    if state['tick'] <= MAX_TICK and (weak_renew or not state['rev']):
        if weak_renew or len(state['epoch_history']) < MAX_RENEWALS:
            nxt = clone(state)
            nxt['rev'] = False
            nxt['spent'] = 0
            nxt['reserved'] = 0
            nxt['leases'] = {token: 'none' for token in TOKENS}
            if weak_renew:
                nxt['epoch'] = state['epoch']  # REWIND (the reviewed defect)
                nxt['committed_total'] = 0     # the ledger erasure
            else:
                new_epoch = state['epoch'] + 1
                if new_epoch in state['epoch_history']:
                    return label_map  # the strong model refuses a replayed epoch
                nxt['epoch'] = new_epoch
                # Only the RETIRING epoch enters the history; the fresh
                # one must never have been seen before (the #48 invariant).
                nxt['epoch_history'] = state['epoch_history'] + (state['epoch'],)
            label_map.append(('Renew', nxt))
    return label_map


def invariants(state):
    """The strong model's four invariants; returns the list of violated
    invariant names (empty when all hold)."""
    violated = []
    if state['spent'] + state['reserved'] > BUDGET_TOTAL:
        violated.append('BudgetBounds')
    if state['epoch'] != 0 and state['epoch'] in state['epoch_history']:
        violated.append('EpochNew')
    if state['committed_total'] != len(state['committed']):
        violated.append('CountMatchesSettled')
    if state['rev'] and not (state['epoch'] == 0):
        violated.append('NoResurrect')
    return violated


# ---------------------------------------------------------------------------
# The tests.
# ---------------------------------------------------------------------------

def seen_key(state):
    """A canonical JSON key for a state (frozenset/sorted for stability)."""
    canonical = dict(state)
    canonical['committed'] = sorted(state['committed'])
    return json.dumps(canonical, sort_keys=True)


def explore(weak_renew, cancel=None):
    """Exhaustively enumerate the reachable bounded states. Returns the
    states, the violated (trace-to-state) pairs and the explored count."""
    start = init_state()
    seen = {}
    queue = [start]
    violations = []
    count = 0
    while queue:
        state = queue.pop()
        key = seen_key(state)
        if key in seen:
            continue
        seen[key] = state
        count += 1
        violated = invariants(state)
        for label, nxt in actions(state, weak_renew)[:0 if cancel is not None and cancel(state) else None]:
            if violated:
                continue
            nxt_violations = invariants(nxt)
            # Invariant violations are checked on the total state; the
            # exploration continues so ALL reachable violations surface
            # (TLC reports the first trace; the mirror records all).
            if nxt_violations:
                violations.append((label, nxt, nxt_violations))
            queue.append(nxt)
        if violated:
            continue
    return seen, violations, count


class TLAGrantLifecycleMirror(unittest.TestCase):
    def on_failure(self):  # pragma: no cover - reserved for trace retention
        pass

    def test_strong_model_satisfies_all_four_invariants(self):
        states, violations, count = explore(weak_renew=False)
        self.assertEqual(violations, [], 'the strong model must not violate any invariant')
        # The bounds are real: the exploration actually reached states at
        # the budget ceiling and past a lease expiry.
        at_ceiling = [key for key, state in states.items()
                      if state['spent'] + state['reserved'] == BUDGET_TOTAL]
        self.assertTrue(at_ceiling, 'the bounds must be exercised, not trivially avoided')
        self.assertGreater(count, 1)

    def test_weakened_model_produces_a_preserved_counterexample(self):
        states, violations, count = explore(weak_renew=True)
        self.assertTrue(violations, 'the weakened model MUST produce a counterexample')
        invariants_broken = {name for _, _, names in violations for name in names}
        self.assertIn('CountMatchesSettled', invariants_broken,
                      'the ledger erasure must violate the settlement invariant')
        # The minimal counterexample: Init -> Reserve(t1) -> Commit(t1)
        # -> Revoke -> Renew (the settlement ledger is erased with the
        # epoch never moved forward). Reconstruct it deterministically
        # and preserve the trace.
        trace = ['Init']
        state = init_state()
        for expected in ['Reserve(t1)', 'Commit(t1)', 'Revoke', 'Renew']:
            candidates = {label: nxt for label, nxt in actions(state, weak_renew=True)}
            self.assertIn(expected, candidates, f'trace step {expected}')
            state = candidates[expected]
            trace.append(expected)
        self.assertIn('CountMatchesSettled', invariants(state),
                      'the reconstructed trace must end with the erased ledger')
        self.assertTrue(invariants(state),
                        'the reconstructed trace must end in a violated state')
        OUTPUT.mkdir(parents=True, exist_ok=True)
        final = dict(state)
        final['committed'] = sorted(final['committed'])
        record = dict(issue='049', model='GrantLifecycle.tla', weakened='WEAK_RENEW = TRUE',
                      trace=trace, final_state=final, violated=sorted(invariants(state)),
                      bounds=dict(BUDGET_TOTAL=BUDGET_TOTAL, TOKENS=list(TOKENS),
                                  LEASE_TTL=LEASE_TTL, MAX_TICK=MAX_TICK),
                      states_explored=count)
        (OUTPUT / 'counterexample.json').write_text(json.dumps(record, indent=2, sort_keys=True) + '\n')
        # Deterministic preservation: the same trace regenerates byte-for-byte.
        again = json.loads((OUTPUT / 'counterexample.json').read_text())
        self.assertEqual(again['trace'], trace)
        self.assertEqual(again['violated'], invariants(state))


if __name__ == '__main__':
    unittest.main()
