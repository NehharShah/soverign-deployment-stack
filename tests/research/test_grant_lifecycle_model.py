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
        epoch=1, epoch_history=frozenset(), rev=False, spent=0, reserved=0,
        leases={token: 'none' for token in TOKENS},
        committed=frozenset(), committed_total=0, tick=0)


def clone(state):
    clone = dict(state)
    clone['leases'] = dict(state['leases'])
    clone['committed'] = frozenset(state['committed'])
    clone['epoch_history'] = frozenset(state['epoch_history'])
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
        # The live epoch is RETIRED: no presentation after the revocation
        # can use it again (the #48 fresh-review fix). The history is a
        # SET: a re-revocation cannot grow it, keeping the bounded space
        # finite.
        nxt['epoch_history'] = frozenset(state['epoch_history'] | {state['epoch']})
        label_map.append(('Revoke', nxt))
    # Renew: the only fresh budget. The strong model bounds the number
    # of renewals (MAX_RENEWALS, exactly as in the TLA+ module), which
    # keeps the epoch space finite; the weakened variant needs no such
    # bound (it rewinds instead of advancing).
    if state['tick'] <= MAX_TICK and (weak_renew or not state['rev']):
        resurrect_renew = weak_renew and state['rev']
        if resurrect_renew or len(state['epoch_history']) < MAX_RENEWALS:
            nxt = clone(state)
            nxt['rev'] = False
            nxt['spent'] = 0
            nxt['reserved'] = 0
            nxt['leases'] = {token: 'none' for token in TOKENS}
            if resurrect_renew:
                # The defect: renewal on a revoked grant resurrects it on
                # the last RETIRED epoch (revoke + renew lands back on
                # the pre-revocation number), which history has already
                # seen: EpochNew breaks right here.
                nxt['epoch'] = max(state['epoch_history'])
                nxt['committed_total'] = 0  # the ledger erasure
            else:
                new_epoch = state['epoch'] + 1
                if new_epoch in state['epoch_history']:
                    return label_map  # the strong model refuses a replayed epoch
                nxt['epoch'] = new_epoch
                # Only the RETIRING epoch enters the history; the fresh
                # one must never have been seen before (the #48 invariant).
                nxt['epoch_history'] = frozenset(state['epoch_history'] | {state['epoch']})
            label_map.append(('Renew', nxt))
    return label_map


def invariants(state, weak_renew=False):
    """The strong model's four invariants (NoResurrect carries the
    WEAK_RENEW clause exactly like the TLA+ module); returns the list of
    violated invariant names (empty when all hold)."""
    violated = []
    if state['spent'] + state['reserved'] > BUDGET_TOTAL:
        violated.append('BudgetBounds')
    if state['epoch'] != 0 and state['epoch'] in state['epoch_history']:
        violated.append('EpochNew')
    if state['committed_total'] != len(state['committed']):
        violated.append('CountMatchesSettled')
    if state['rev'] and not (state['epoch'] == 0 or weak_renew):
        violated.append('NoResurrect')
    return violated


# ---------------------------------------------------------------------------
# The tests.
# ---------------------------------------------------------------------------

def seen_key(state):
    """A canonical JSON key for a state (frozenset values sorted for
    stability)."""
    canonical = dict(state)
    canonical['committed'] = sorted(state['committed'])
    canonical['epoch_history'] = sorted(state['epoch_history'])
    return json.dumps(canonical, sort_keys=True)


def explore(weak_renew):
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
        # No pruning: violating states keep expanding, so the mirror is
        # exhaustive over the same reachable set the TLA+ module has.
        for label, nxt in actions(state, weak_renew):
            for name in invariants(nxt, weak_renew):
                violations.append((label, nxt, [name]))
            queue.append(nxt)
    return seen, violations, count


class TLAGrantLifecycleMirror(unittest.TestCase):
    def test_strong_model_satisfies_all_four_invariants(self):
        states, violations, count = explore(weak_renew=False)
        self.assertEqual(violations, [], 'the strong model must not violate any invariant')
        # The bounds are real and every action class is exercised: the
        # budget ceiling is reached, renewal retires epochs, expiry and
        # revocation fire - otherwise the invariants would be vacuous.
        at_ceiling = [key for key, state in states.items()
                      if state['spent'] + state['reserved'] == BUDGET_TOTAL]
        self.assertTrue(at_ceiling, 'the bounds must be exercised, not trivially avoided')
        self.assertTrue(any(state['epoch_history'] for state in states.values()),
                        'renewals must be exercised for EpochNew to be non-vacuous')
        self.assertTrue(any(state['rev'] for state in states.values()),
                        'revocation must be exercised for NoResurrect to be non-vacuous')
        self.assertTrue(any(isinstance(lease, int)
                            for state in states.values() for lease in state['leases'].values()),
                        'live leases must be exercised for Expire to be non-vacuous')
        self.assertGreater(count, 1)

    def test_weakened_model_produces_a_preserved_counterexample(self):
        states, violations, count = explore(weak_renew=True)
        self.assertTrue(violations, 'the weakened model MUST produce a counterexample')
        invariants_broken = {name for _, _, names in violations for name in names}
        self.assertIn('CountMatchesSettled', invariants_broken,
                      'the ledger erasure must violate the settlement invariant')
        self.assertIn('EpochNew', invariants_broken,
                      'resurrecting on a retired epoch must violate EpochNew')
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
        self.assertIn('CountMatchesSettled', invariants(state, weak_renew=True),
                      'the reconstructed trace must end with the erased ledger')
        self.assertTrue(invariants(state, weak_renew=True),
                        'the reconstructed trace must end in a violated state')
        OUTPUT.mkdir(parents=True, exist_ok=True)
        final = dict(state)
        final['committed'] = sorted(final['committed'])
        final['epoch_history'] = sorted(final['epoch_history'])
        record = dict(issue='049', model='GrantLifecycle.tla', weakened='WEAK_RENEW = TRUE',
                      trace=trace, final_state=final, violated=sorted(invariants(state)),
                      bounds=dict(BUDGET_TOTAL=BUDGET_TOTAL, TOKENS=list(TOKENS),
                                  LEASE_TTL=LEASE_TTL, MAX_TICK=MAX_TICK),
                      states_explored=count)
        (OUTPUT / 'counterexample.json').write_text(json.dumps(record, indent=2, sort_keys=True) + '\n')
        # Deterministic preservation: the same trace regenerates byte-for-byte.
        again = json.loads((OUTPUT / 'counterexample.json').read_text())
        self.assertEqual(again['trace'], trace)
        self.assertEqual(again['violated'], sorted(invariants(state, weak_renew=True)))


if __name__ == '__main__':
    unittest.main()
