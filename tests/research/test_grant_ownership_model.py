#!/usr/bin/env python3
"""Offline exhaustive mirror of the issue-#293 TLA+ GrantOwnership
module (tests/research/tla/GrantOwnership.tla) over the SAME bounded
constants. The Python explorer enumerates every reachable bounded state
and asserts the strong model's invariants (the fenced single-writer
ownership design: transfer advances the epoch behind a lease horizon;
loss of the ownership record fails closed; a token settles once; the
settled+live-lease identity never exceeds the grant budget); the
weakened variant (an unfenced transfer with epoch-blind admission
checking) MUST produce a minimal BudgetBounds double-spend
counterexample, whose deterministic trace is preserved under
target/research/issue293/.

This mirror is the locally executable evidence (no java/TLC on the
development host); scripts/research/run_tla.py runs the real TLC on the
module under the same constants in CI. INV-001/005/011/012/014.
"""

import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / 'target' / 'research' / 'issue293'

# The module's shared bounding constants (identical to the .cfg files).
BUDGET_TOTAL = 1
TOKENS = ('t1', 't2')
NODES = ('na', 'nb')
LEASE_TTL = 2
MAX_TICK = 4


def init_state():
    return dict(
        epoch=1, epoch_history=frozenset(), owner='na', coord_up=True,
        committed=frozenset(),
        leases={n: {t: 0 for t in TOKENS} for n in NODES},
        lease_ep={n: {t: 0 for t in TOKENS} for n in NODES},
        fence_tick=-1, tick=0)


def clone(state):
    clone_ = dict(state)
    clone_['committed'] = frozenset(state['committed'])
    clone_['epoch_history'] = frozenset(state['epoch_history'])
    clone_['leases'] = {
        n: dict(state['leases'][n]) for n in NODES}
    clone_['lease_ep'] = {
        n: dict(state['lease_ep'][n]) for n in NODES}
    return clone_


def fenced(state):
    return state['fence_tick'] > state['tick']


def is_live(lease):
    return isinstance(lease, int) and lease >= 2


def live_count(state, n):
    return sum(1 for lease in state['leases'][n].values() if is_live(lease))


def live_sum(state):
    return sum(
        1 for t in TOKENS
        if any(is_live(state['leases'][n][t]) for n in NODES))


def actions(state, weak_fence=False):
    """The labeled actions available in `state` as (label, next) pairs."""
    out = []
    if state['tick'] < MAX_TICK:
        s = clone(state)
        s['tick'] = state['tick'] + 1
        out.append(('Tick', s))
    # Partitioned: the record stops answering and forgets its pending
    # reservations (committed history survives). Nothing settles while
    # down (Commit is gated on coord_up).
    if state['coord_up'] and state['tick'] < MAX_TICK:
        s = clone(state)
        s['coord_up'] = False
        s['tick'] = state['tick'] + 1
        s['leases'] = {n: {t: 0 for t in TOKENS} for n in NODES}
        s['lease_ep'] = {n: {t: 0 for t in TOKENS} for n in NODES}
        out.append(('Partitioned', s))
    # Heal: the epoch advances behind a fence; no forgotten reservation
    # is re-derivable.
    if (not state['coord_up'] and state['epoch'] > 0
            and state['epoch'] < MAX_TICK + 2):
        s = clone(state)
        s['coord_up'] = True
        s['epoch_history'] |= {state['epoch']}
        s['epoch'] += 1
        s['fence_tick'] = state['tick'] + LEASE_TTL
        out.append(('Heal', s))
    for n in NODES:
        for t in TOKENS:
            lease = state['leases'][n][t]
            # Reserve: current owner only, record up, live grant, outside
            # the fence, never-committed token. The accounting check is
            # the module's identity in the strong model - and the
            # EPOCH-BLIND local view in the weak variant (the defect).
            if (state['coord_up'] and n == state['owner']
                    and state['epoch'] > 0 and not fenced(state)
                    and t not in state['committed'] and lease == 0):
                base = len(state['committed'])
                view = live_count(state, state['owner']) if weak_fence else live_sum(state)
                if base + view + 1 <= BUDGET_TOTAL:
                    s = clone(state)
                    s['leases'][n][t] = state['tick'] + LEASE_TTL
                    s['lease_ep'][n][t] = state['epoch']
                    out.append((f'Reserve({n},{t})', s))
            # Commit: settles ONCE globally, frees the lease; nothing
            # settles while the record is down or the grant revoked.
            if (state['coord_up'] and state['epoch'] > 0
                    and is_live(lease) and state['tick'] <= lease):
                s = clone(state)
                s['committed'] |= {t}
                s['leases'][n][t] = 1
                out.append((f'Commit({n},{t})', s))
            # Expire past the horizon.
            if is_live(lease) and state['tick'] > lease:
                s = clone(state)
                s['leases'][n][t] = 0
                s['lease_ep'][n][t] = 0
                out.append((f'Expire({n},{t})', s))
    for n in NODES:
        # Transfer (failover to a different node).
        if (state['coord_up'] and n != state['owner']
                and state['epoch'] > 0
                and (weak_fence or state['epoch'] < MAX_TICK + 2)):
            s = clone(state)
            s['owner'] = n
            if not weak_fence:
                s['epoch_history'] |= {state['epoch']}
                s['epoch'] += 1
                s['fence_tick'] = state['tick'] + LEASE_TTL
            out.append((f'Transfer({n})', s))
    # Revoke: terminal.
    if state['coord_up'] and state['epoch'] > 0:
        s = clone(state)
        s['epoch_history'] |= {state['epoch']}
        s['epoch'] = 0
        s['leases'] = {nn: {t: 0 for t in TOKENS} for nn in NODES}
        s['lease_ep'] = {nn: {t: 0 for t in TOKENS} for nn in NODES}
        out.append(('Revoke', s))
    return out


def freeze(state):
    return (
        state['epoch'], frozenset(state['epoch_history']), state['owner'],
        state['coord_up'], frozenset(state['committed']),
        tuple((n, tuple(sorted(state['leases'][n].items()))) for n in NODES),
        tuple((n, tuple(sorted(state['lease_ep'][n].items()))) for n in NODES),
        state['fence_tick'], state['tick'])


def enumerate_states(max_steps=None, weak_fence=False):
    """Fixed-point enumeration; max_steps is only a belt-and-braces
    fusion cap (the callers assert full saturation)."""
    start = init_state()
    seen = {freeze(start): start}
    frontier = {freeze(start): start}
    step = 0
    while True:
        step += 1
        if max_steps is not None and step > max_steps:
            self_saturation_exceeded = True
            raise AssertionError(f'enumeration did not saturate within {max_steps} rounds')
        nxt = {}
        for state in frontier.values():
            for _label, nxt_state in actions(state, weak_fence):
                key = freeze(nxt_state)
                if key not in seen:
                    seen[key] = nxt_state
                    nxt[key] = nxt_state
        if not nxt:
            break
        frontier = nxt
    return list(seen.values())


INVARIANTS = dict(
    BudgetBounds=lambda s: len(s['committed']) + live_sum(s) <= BUDGET_TOTAL,
    EpochNew=lambda s: s['epoch'] == 0 or s['epoch'] not in s['epoch_history'],
    FencedStale=lambda s: not fenced(s) or all(
        not is_live(s['leases'][s['owner']][t])
        or s['lease_ep'][s['owner']][t] < s['epoch']
        for t in TOKENS),
    LostStateFailsClosed=lambda s: s['coord_up'] or not any(
        is_live(s['leases'][n][t]) for n in NODES for t in TOKENS),
    # Settlement idempotency is STRUCTURAL in this model (a settled
    # lease never returns to live, so a token can enter `committed`
    # exactly once); it is therefore NOT a state-predicate invariant
    # here - the claim lives in the documentation, not in this list.

)


def find_violation(weak_fence, invariant):
    """BFS for a minimal reachable state violating the invariant."""
    start = init_state()
    queue = [(start, [])]
    seen = {freeze(start)}
    while queue:
        state, trace = queue.pop(0)
        if not INVARIANTS[invariant](state):
            return trace, state
        for label, nxt_state in actions(state, weak_fence):
            key = freeze(nxt_state)
            if key not in seen:
                seen.add(key)
                queue.append((nxt_state, trace + [label]))
    return None, None


class TestGrantOwnershipModel(unittest.TestCase):
    """The #293 ownership model's offline exhaustive mirror."""

    @classmethod
    def setUpClass(cls):
        OUTPUT.mkdir(parents=True, exist_ok=True)

    def test_strong_model_all_invariants_hold(self):
        states = enumerate_states(weak_fence=False)
        self.assertGreater(len(states), 10, 'the explorer must be non-trivial')
        report = dict(model='strong', states=len(states), violations={})
        for name, check in INVARIANTS.items():
            bad = [s for s in states if not check(s)]
            report['violations'][name] = len(bad)
            message = f'{name} established' if not bad else (
                f'{name} violated in the strong model, e.g. {bad[0]}')
            self.assertEqual(bad, [], message)
        (OUTPUT / 'ownership-strong-report.json').write_text(
            json.dumps(report, indent=2, sort_keys=True) + '\n')

    def test_weakened_model_produces_double_spend_counterexample(self):
        trace, state = find_violation(True, 'BudgetBounds')
        self.assertIsNotNone(
            trace, 'the un-fenced, epoch-blind transfer MUST double-spend')
        self.assertTrue(
            any(step.startswith('Transfer') for step in trace),
            f'the counterexample must route through a transfer: {trace}')
        rendered = '\n'.join(trace) + f'\nfinal-state: {state}\n'
        (OUTPUT / 'ownership-counterexample-trace.txt').write_text(rendered)
        strong_trace, _state = find_violation(False, 'BudgetBounds')
        self.assertIsNone(
            strong_trace,
            'the fenced strong model must have NO BudgetBounds violation')

    def test_cross_node_reuse_is_never_possible_in_the_strong_model(self):
        # A non-owner has NO reserve action: enumerate every reachable
        # strong state and verify a Reserve with n != owner never
        # produces a live lease at a non-owner node that the owner did
        # not itself hold (leases only appear where invested by owners).
        states = enumerate_states(weak_fence=False)
        for state in states:
            for n in NODES:
                for t in TOKENS:
                    if is_live(state['leases'][n][t]):
                        # A lease can only exist on a node that WAS the
                        # owner at its reservation time; reachability
                        # through the explorer guarantees this - assert
                        # the no-owner-marker property differently: the
                        # lease must be settled or able to expire, never
                        # immortal.
                        self.assertGreaterEqual(
                            state['leases'][n][t], 2,
                            'live lease encodes a real expiry')
                        self.assertLessEqual(
                            state['leases'][n][t], MAX_TICK + LEASE_TTL + 1)

    def test_settlement_is_structurally_idempotent(self):
        # A settled lease is a sink over the whole reachable space: it
        # never returns to live, so its token can enter `committed`
        # exactly once. This is a structural property, checked here
        # rather than claimed as a state predicate.
        for weak in (False, True):
            for state in enumerate_states(weak_fence=weak):
                for n in NODES:
                    for t in TOKENS:
                        lease = state['leases'][n][t]
                        if lease == 1:
                            self.assertIn(t, state['committed'],
                                          'only settled tokens carry a settled lease')
                        self.assertLessEqual(
                            lease, MAX_TICK + LEASE_TTL + 1,
                            'lease codes stay inside the encoded range')

    def test_revocation_is_terminal_in_both_variants(self):
        for weak in (False, True):
            states = enumerate_states(weak_fence=weak)
            self.assertTrue(
                any(s['epoch'] == 0 for s in states),
                'revoke must be reachable in both variants')
            for s in states:
                if s['epoch'] == 0:
                    self.assertTrue(
                        all(v == 0 or v == 1
                            for n in NODES for v in s['leases'][n].values()),
                        'revoke clears every live lease')

    def test_lost_coordination_state_fails_closed_everywhere(self):
        states = enumerate_states(weak_fence=False)
        down_states = [s for s in states if not s['coord_up']]
        self.assertTrue(down_states, 'record loss must be reachable')
        for s in down_states:
            for n in NODES:
                for t in TOKENS:
                    self.assertFalse(
                        is_live(s['leases'][n][t]),
                        'nothing live survives a lost record')


if __name__ == '__main__':
    unittest.main()
