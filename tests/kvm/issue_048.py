#!/usr/bin/env python3
"""Revocation and durable grant-budget semantics (issue #48): admission,
accounting and revocation share explicit rules, so concurrent requests,
retries and replacements cannot exceed grants.

The full linearization/lease/budget semantics are specified and unit-
tested in the host crate (`src/grant.rs`: `reserve`/`commit`/
`expire_leases`, idempotent operation tokens, stale/revoked/cross-node
fail-closed denials — exercised by `tests/issue_048.rs`). This KVM suite
ties the same rules to real guests:

- **Concurrent revocation**: while one workload streams permitted
  operations (a real thread, real effects), the other workload's whole
  stack is replaced/revoked. Every committed effect stays counted
  exactly once in the durable sink ledger; the revoked workload's
  post-revocation operations deny with zero effect, and the revoked
  workload's replacement confirm is asserted before its close.
- **Replica/restart replay**: a full replacement never resets the
  budget: the cumulative sink ledger only grows, per-generation gateway
  accounting is recorded, and a stale-generation message replay denies
  while the fresh generation operates.
- **V0 cross-node grant reuse denied / duplicate retries fail closed**:
  bridge records with a missing or foreign identity (version-0-shaped,
  wrong principal, wrong cid) deny; a replayed settled record after the
  generation it was minted under has been revoked denies with zero
  effect — the numeric budget rules stay in the host crate where the
  durable ledger lives.

Requires the disposable KVM host and the prepared #15-#18 fixtures, then:
`sudo env SOVEREIGN_KVM_TEST_HOST=1 unshare --net python3
tests/kvm/issue_048.py`. Absence of hardware is a failure, never a skip.
Python orchestrates; the ingress parsing and PHP fixture are the
#15/#17 Rust/guest path. INV-001/002/005/006/007/008/009/010/011/012/
014.
"""
from datetime import datetime, timezone
import json
import platform
import signal
import subprocess
import sys
import threading
import unittest

import issue_010 as launch
import issue_015 as ingress
import issue_016 as outbound
import issue_018 as containment

from prepare_gateway import verify as verify_gateway
from prepare_ingress import verify as verify_ingress
from prepare_outbound import verify as verify_outbound
from prepare_rce import verify as verify_rce

STREAM_OPS = 4
OBSERVATIONS = []


class BudgetTests(containment.ContainmentTests):
    """The #18 stack, driven for revocation/replay/budget convergence."""

    @property
    def keepalive_lock(self):
        if not hasattr(self, '_keepalive_lock'):
            self._keepalive_lock = threading.Lock()
        return self._keepalive_lock

    def keep_controls_alive(self):
        # The concurrent scenario drives control channels from two
        # threads: the keep-alive and the revocation exchange serialize
        # on one lock so a control stream never sees interleaved frames.
        with self.keepalive_lock:
            super().keep_controls_alive()

    def record(self, scenario, **extra):
        for machine in self.machines:
            if machine.process.poll() is None:
                self.assertEqual(launch.api(machine.socket, 'GET', '/vm/config'),
                                 self.configurations[machine.identifier])
                self.assertEqual(launch.api(machine.socket, 'GET', '/')['state'], 'Running')
        self.traps.assert_silent(self)
        gateways = {}
        for endpoint in self.endpoints:
            if endpoint.process.poll() is None:
                stats = endpoint.stats()['gateway']
                gateways[endpoint.principal] = (stats['dispatched'], stats['denied'], stats['failed'])
        sinks = {principal: sink.snapshot() for principal, sink in self.sinks.items()}
        OBSERVATIONS.append(dict(scenario=scenario, gateways=gateways, sinks=sinks, **extra))

    def replacement(self, key, principal, cid):
        """The #45-#47 whole-stack replacement with the retired-trace
        discipline; rebinds the attribute and returns the true retired
        generation."""
        instance = getattr(self, key)
        old_generation = instance[1].generation
        old_route = self.route(instance)
        old_machine = instance[0]
        old_endpoint = instance[1]
        self.validate_now(instance)
        retired_trace = self.trace_paths[principal]
        self.trace_paths[principal] = retired_trace.with_name(
            retired_trace.name + '-retired-%s' % old_generation)
        with launch.defer_interrupts():
            for resource in [old_route, instance[2], instance[1], instance[0]]:
                self.resources.remove(resource)
                resource.close()
        self.assertEqual(old_machine.process.returncode, -signal.SIGTERM,
                         'old workload exited by anything other than the requested stop')
        # The retired endpoint leaves the validation set, and the fresh
        # guest (plain echo fixture at boot) re-selects the vulnerable
        # PHP fixture like the reviewed 045-047 twins, so every staged
        # probe below is evaluated, not echoed.
        self.endpoints.remove(old_endpoint)
        new = self.instance(principal, cid)
        self.assertNotEqual(new[0].process.pid, old_machine.process.pid,
                            'a stale process identity claims to be the new instance')
        status, data = new[2].exchange(b'php-vuln', opcode=7)
        self.assertEqual((status, data), (0, b'OK'))
        setattr(self, key, new)
        return new, old_generation

    def test_concurrent_revocation_keeps_committed_effects_counted_once(self):
        for instance in [self.a, self.b]:
            self.compromise(instance)
            self.stage(instance, '/scratch/l', containment.LIBRARY.encode())
        effects_beta_before = self.sinks['beta'].snapshot()['effects']
        # Stream permitted operations on alpha CONCURRENTLY with beta's
        # revocation: commit accounting must converge to exactly the
        # dispatched count with no loss and no double-count.
        streamed = []
        def stream():
            try:
                for _ in range(STREAM_OPS):
                    self.permitted(self.a)
                    streamed.append(1)
            except BaseException as error:  # surfaced below
                streamed.append(error)
        worker = threading.Thread(target=stream)
        worker.start()
        self.permitted(self.b)
        effects_committed_before = self.sinks['beta'].snapshot()['effects']
        # Concurrent revocation of beta: stale frames deny; no new effect
        # lands after it.
        with launch.defer_interrupts():
            with self.keepalive_lock:
                self.assertEqual(self.b[2].exchange(b'', opcode=5),
                                 (0, b'REPLACED'))
            self.b[1].close()
        worker.join(timeout=30)
        self.assertFalse(worker.is_alive(), 'the concurrent stream wedged')
        for item in streamed:
            if isinstance(item, BaseException):
                raise item
        self.assertEqual(len(streamed), STREAM_OPS)
        # The committed effects survived exactly: no loss, no duplicate.
        alpha_effects = self.sinks['alpha'].snapshot()['effects']
        self.assertEqual(alpha_effects, STREAM_OPS,
                         'committed effects must equal the dispatched count exactly')
        # The revoked workload's pre-revocation commit stays counted; its
        # post-revocation operations deny with zero effect both at the
        # bridge and the gateway layer.
        self.assertEqual(self.sinks['beta'].snapshot()['effects'], effects_committed_before)
        self.assertEqual(self.sinks['beta'].snapshot()['effects'] - effects_beta_before, 1)
        self.stage(self.b, '/scratch/o', self.operation(self.b).encode())
        self.run_php(self.b, 'echo op("beta",4);', 'revocation',
                     'post_revocation_operation', 'denied', tokens=[b'D'])
        self.assertEqual(self.sinks['beta'].snapshot()['effects'], effects_committed_before)
        # Alpha's binding is untouched by beta's revocation.
        self.permitted(self.a)
        self.assertEqual(self.sinks['alpha'].snapshot()['effects'], STREAM_OPS + 1)
        self.record('concurrent_revocation',
                    alpha_committed=alpha_effects, beta_committed_before=effects_committed_before,
                    beta_committed_after=self.sinks['beta'].snapshot()['effects'])

    def test_replica_restart_never_resets_the_budget_ledger(self):
        for instance in [self.a, self.b]:
            self.compromise(instance)
            self.stage(instance, '/scratch/l', containment.LIBRARY.encode())
        self.permitted(self.a)
        cumulative = {'alpha': self.sinks['alpha'].snapshot()['effects']}
        old_message = self.operation(self.a)
        replaced, retired = self.replacement('a', 'alpha', 3)
        # The restart cannot reset the budget: the ledger only grows and
        # the fresh generation operates under the same cumulative truth.
        self.stage(self.a, '/scratch/l', containment.LIBRARY.encode())
        self.permitted(self.a)
        cumulative['alpha'] = self.sinks['alpha'].snapshot()['effects']
        self.assertEqual(cumulative['alpha'], 2, 'ledger must accumulate across generations')
        # Replica/restart replay: a stale-generation message denies; a
        # duplicate retry of it denies again with zero effect.
        self.permitted(self.a, message=old_message, verdict='D')
        self.permitted(self.a, message=old_message, verdict='D')
        # Stale-epoch-shaped record replays (the neighbour's own record on
        # the replacement) deny; V0-shaped records (missing identity) deny
        # at the bridge frame level with zero effect.
        # The raw envelope lies about the CID, so the fresh binding denies
        # it. Through the crate bridge the deny is the fail-closed failure
        # tuple (the gateway sends the literal DENIED bytes, which the
        # bridge rejects as not-a-reply), and the denial itself is
        # evidenced by the gateway's own accounting.
        raw = json.dumps(dict(version=1, principal='alpha', cid=4, message='stolen')).encode()
        sink_before = self.sinks['beta'].snapshot()
        gateway_before = self.a[1].stats()
        self.assertEqual(self.bridge(self.a, raw), (1, b''))
        gateway_after = self.a[1].stats()
        self.assertEqual(gateway_after['gateway']['denied'],
                         gateway_before['gateway']['denied'] + 1)
        self.assertEqual(gateway_after['gateway']['dispatched'],
                         gateway_before['gateway']['dispatched'])
        self.assertEqual(self.sinks['beta'].snapshot(), sink_before,
                         'the forged frame must leave the durable ledger untouched')
        self.record('replica_restart_budget',
                    cumulative=cumulative,
                    retired_generation=retired, active_generation=replaced[1].generation,
                    stale_denied=True)

    def test_v0_grant_reuse_and_duplicate_retries_fail_closed(self):
        for instance in [self.a, self.b]:
            self.compromise(instance)
            self.stage(instance, '/scratch/l', containment.LIBRARY.encode())
        # V0/V0-shaped grant presentations: records without an identity
        # (missing principal/cid), a foreign principal (cross-node reuse
        # in this fixture's single-node grammar) and a version-0 miss all
        # deny with zero effects.
        before = {principal: self.sinks[principal].snapshot() for principal in ['alpha', 'beta']}
        # Same lane shape as above: identity/field validation denials
        # through the crate bridge are the failure tuple with the
        # gateway's denies advancing and nothing dispatched.
        gateway_before = self.a[1].stats()
        for bad in [
            json.dumps(dict(message='no identity')),
            json.dumps(dict(version=1, principal='gamma', cid=7, message='unknown node')),
        ]:
            self.assertEqual(self.bridge(self.a, bad.encode()), (1, b''))
        gateway_after = self.a[1].stats()
        self.assertEqual(gateway_after['gateway']['denied'],
                         gateway_before['gateway']['denied'] + 2)
        self.assertEqual(gateway_after['gateway']['dispatched'],
                         gateway_before['gateway']['dispatched'])
        self.permitted(self.b, message=self.operation(self.a), principal='alpha',
                       cid=3, verdict='D')
        self.assertEqual({p: self.sinks[p].snapshot() for p in ['alpha', 'beta']}, before)
        # Duplicate retry: the settled record replayed after its
        # generation was revoked fails closed with zero effect.
        self.permitted(self.a)
        settled = self.operation(self.a)
        replaced, retired = self.replacement('a', 'alpha', 3)
        self.stage(self.a, '/scratch/l', containment.LIBRARY.encode())
        settled_effects = self.sinks['alpha'].snapshot()['effects']
        self.permitted(self.a, message=settled, verdict='D')
        self.assertEqual(self.sinks['alpha'].snapshot()['effects'], settled_effects,
                         'a replayed settled record must not count twice')
        self.record('v0_and_retries',
                    retired_generation=retired, active_generation=replaced[1].generation,
                    v0_denied=True, retry_denied=True)


def main():
    launch.OUTPUT.mkdir(parents=True, exist_ok=True)
    path = launch.OUTPUT / 'issue048-report.json'
    path.unlink(missing_ok=True)
    launch.prerequisites()
    namespace = outbound.isolate_targets()
    subprocess.run(['ip', 'addr', 'add', '203.0.113.7/32', 'dev', 'lo'], check=True)
    subprocess.run(['ip', '-6', 'addr', 'add', '2001:db8::1/128', 'dev', 'lo', 'nodad'], check=True)
    assets = launch.verify_assets()
    rce_build, outbound_build = verify_rce(), verify_outbound()
    ingress_build, gateway_build = verify_ingress(), verify_gateway()
    names = ['test_concurrent_revocation_keeps_committed_effects_counted_once',
             'test_replica_restart_never_resets_the_budget_ledger',
             'test_v0_grant_reuse_and_duplicate_retries_fail_closed']
    result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(BudgetTests(name) for name in names))
    report = dict(issue='048', commit=subprocess.check_output(
        ['git', 'rev-parse', 'HEAD'], cwd=launch.ROOT, text=True).strip(),
        timestamp=datetime.now(timezone.utc).isoformat(), kernel=platform.release(),
        tests_run=result.testsRun, failures=len(result.failures), errors=len(result.errors),
        skipped=len(result.skipped), assets=assets, rce_build=rce_build,
        gateway_build=gateway_build, ingress_build=ingress_build,
        outbound_build=outbound_build, observations=OBSERVATIONS,
        containment_probes=containment.PROBES, machines=launch.RECORDS,
        ingress_lifecycle=ingress.LIFECYCLES, namespace=namespace,
        diagnostics=[containment.redact(s) for _, s in result.failures + result.errors],
        scope='revocation/replay/budget-convergence semantics in the fixture stack; '
              'the numeric linearization/lease rules live in the host crate '
              '(src/grant.rs, tests/issue_048.rs); not an escape-prevention or '
              'production-admission claim')
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    # Eight guest lifetimes: scenario 1 booted 2 (endpoint-level revocation
    # only), scenarios 2 and 3 replaced one workload each (2+1).
    complete = len(launch.RECORDS) == 8 and all(
        machine['boot_observed'] and machine['cleanup_verified']
        and machine['root_sha256_before'] == machine['root_sha256_after_stop']
        and machine['root_fd_access_modes'] == [0]
        for machine in launch.RECORDS)
    clean_ingress = len(ingress.LIFECYCLES) == 3 and all(
        item['exit_code'] == 0 and item['stats']['revoked']
        for lifecycle in ingress.LIFECYCLES for item in lifecycle['ingresses'])
    print('issue 048: %d/%d scenarios; machines complete=%s; ingress clean=%s; report %s' % (
        result.testsRun - len(result.failures) - len(result.errors), result.testsRun,
        complete, clean_ingress, path))
    for index, diagnostic in enumerate(report['diagnostics']):
        print('budget failure %d:\n%s' % (index, diagnostic[-2500:]), file=sys.stderr)
    return 0 if result.wasSuccessful() and result.testsRun == 3 and not result.skipped \
        and complete and clean_ingress and len(OBSERVATIONS) == 3 else 1


if __name__ == '__main__':
    try:
        with launch.handle_interrupts():
            sys.exit(main())
    except launch.HarnessInterrupted as error:
        print('harness interrupted: %r' % (error,), file=sys.stderr)
        sys.exit(1)
    except (OSError, RuntimeError) as error:
        print('harness failed: %r' % (error,), file=sys.stderr)
        sys.exit(1)
