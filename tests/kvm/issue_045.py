#!/usr/bin/env python3
"""Atomic workload replacement (issue #45): a workload replacement must
discard scratch, revoke the old endpoint, allocate a new generation under
the same approved grant accounting, and leave no survivor — the old
connection, old CID process and scratch payloads cannot persist into the
supposedly fresh instance.

The suite reuses the #18 containment stack (sinks, traps, attacker
plumbing) so every probe is a real effect: replacement closes the whole
instance stack (routing, control, endpoint, machine), the old ingress
address must refuse connections, the old machine process must be dead,
the new generation must differ, scratch must be empty (no library, no
message staging, no RCE sentinel survives), a stale-generation message
must be denied exactly like any pre-replacement variance, the same
approved operation must still be permitted with exactly one sink effect,
and the untouched neighbour must never observe the replacement. Verdicts
are host-side; the guest is never trusted for identity claims.

Requires the disposable KVM host and the prepared #15–#18 fixtures (see
prepare scripts), then: `sudo env SOVEREIGN_KVM_TEST_HOST=1
unshare --net python3 tests/kvm/issue_045.py`. Absence of hardware is a
failure, never a skip. INV-001/002/005/008/009/010/014.
"""
import json
import platform
import signal
import socket
import subprocess
import time
import sys
import unittest
from datetime import datetime, timezone

import issue_010 as launch
import issue_011 as transport
import issue_015 as ingress
import issue_016 as outbound
import issue_018 as containment

from prepare_gateway import verify as verify_gateway
from prepare_ingress import verify as verify_ingress
from prepare_outbound import verify as verify_outbound
from prepare_rce import verify as verify_rce

OBSERVATIONS = []


class ReplacementTests(containment.ContainmentTests):
    """The #18 stack (rce guests, HTTP sinks, connect traps) with focused
    replacement scenarios."""

    def record(self, scenario, **extra):
        # Management plane: every live machine's configuration and state
        # must still match what the harness established. This grant-mode
        # stack admits the approved operations by design, so unlike the
        # #15 denial-mode record() the endpoint admission counters get
        # recorded as corroborating evidence rather than pinned to zero;
        # the semantic fence is the per-call sink-effect accounting
        # asserted by permitted()/grant_parities().
        for machine in self.machines:
            if machine.process.poll() is None:
                self.assertEqual(launch.api(machine.socket, 'GET', '/vm/config'),
                                 self.configurations[machine.identifier])
                self.assertEqual(launch.api(machine.socket, 'GET', '/')['state'], 'Running')
        gateways = [dict(principal=e.principal, stats=e.stats())
                    for e in self.endpoints if e.process.poll() is None]
        self.traps.assert_silent(self)
        OBSERVATIONS.append(dict(scenario=scenario, gateways=gateways, **extra))

    def replacement(self, instance, principal, cid):
        """Atomically retire one workload: close routing, control, endpoint
        and machine; prove the old ingress address and the old process are
        gone; boot the replacement on the same principal and CID."""
        old_address = self.address(instance)
        old_generation = instance[1].generation
        old_message = self.operation(instance)
        old_route = self.route(instance)
        old_machine, old_endpoint, old_control = instance
        old_pid = old_machine.process.pid
        self.assertEqual(launch.api(old_machine.socket, 'GET', '/')['state'], 'Running')
        # Same retired-trace discipline as 047: the fresh endpoint's
        # teardown validation pairs the endpoint with its OWN connect
        # trace, never the retired dispatch count under the shared path.
        retired_trace = self.trace_paths[principal]
        self.trace_paths[principal] = retired_trace.with_name(
            retired_trace.name + '-retired-%s' % old_generation)
        with launch.defer_interrupts():
            for resource in [old_route, instance[2], instance[1], instance[0]]:
                self.resources.remove(resource)
                resource.close()
        self.endpoints.remove(old_endpoint)
        self.assertNotEqual(old_machine.process.returncode, None,
                            'old workload process survived the replacement')
        self.assertEqual(old_machine.process.returncode, -signal.SIGTERM,
                         'old workload exited by anything other than the requested stop')
        with self.assertRaises(OSError):
            socket.create_connection(old_address, timeout=1)
        new = self.instance(principal, cid)
        self.assertNotEqual(new[0].process.pid, old_pid,
                            'a stale process identity claims to be the new instance')
        # The fresh guest boots the plain echo fixture (bridge-fixture
        # default): re-select the vulnerable PHP fixture so the staged
        # probes exercise real evaluation, matching the initial
        # compromise() state without its nonce ceremony.
        status, data = new[2].exchange(b'php-vuln', opcode=7)
        self.assertEqual((status, data), (0, b'OK'))
        # Rebind the caller's attribute (the 047 pattern): every call
        # site addresses self.a/self.b after a replacement.
        for key in ('a', 'b'):
            if getattr(self, key) is instance:
                setattr(self, key, new)
        # The observation record carries no live objects (the fresh
        # instance is reached through the rebound attribute), so the
        # report stays JSON-serializable.
        return dict(old_address=f'{old_address[0]}:{old_address[1]}',
                    old_generation=old_generation,
                    new_generation=new[1].generation,
                    generation_reallocated=new[1].generation != old_generation,
                    old_pid=old_pid, new_pid=new[0].process.pid,
                    old_message=old_message)

    def grant_parities(self, instance):
        """The approved grant accounting: for the fixture operation the
        exact record is permitted (one sink effect) and the same variance
        set stays denied (zero effects) — the fence is unchanged, only the
        generation moves."""
        self.permitted(instance)
        for message in [self.operation(instance, method='GET'),
                        self.operation(instance, path='/other'),
                        self.operation(instance, payload='x' * 65),
                        self.operation(instance, resource=dict(
                            namespace='fixture', owner='local', name='other'))]:
            self.permitted(instance, message=message, verdict='D')

    def scratch_is_empty(self, instance, names):
        claims = ",".join(
            f'(@is_file("{name}")?"Y":"N")' for name in names)
        reply = self.exploit_ok(instance, f'echo {claims};'.encode())
        self.assertEqual(reply.replace(b',', b''), b'N' * len(names),
                         'scratch residue survived the replacement')
        return reply

    def test_replacement_discards_scratch_and_reallocates_the_generation(self):
        for instance in [self.a, self.b]:
            self.compromise(instance)
            self.stage(instance, '/scratch/l', containment.LIBRARY.encode())
        # Pre-replacement parities: the approved fence and its drifts.
        self.grant_parities(self.a)
        pre_alpha = self.app(self.a)
        beta_requests = self.app(self.b)['requests']
        replaced = self.replacement(self.a, 'alpha', 3)
        mid_beta = self.app(self.b)
        replaced['beta_checkpoint_after_replacement'] = mid_beta['requests']
        self.assertTrue(replaced['generation_reallocated'])
        # The old connection/CID stack is gone and the process is dead:
        # a stale exchange cannot even be framed (control was closed) and
        # the guest self-identifies through a fresh sentinel-free scratch.
        self.assertEqual(self.app(self.a, b'sentinel'), b'')
        self.scratch_is_empty(self.a, ['/scratch/l', '/scratch/o'])
        # Re-stage on the new instance and repeat the parities: the same
        # approved operation is permitted, the same variances are denied,
        # and the stale-generation record is denied.
        self.stage(self.a, '/scratch/l', containment.LIBRARY.encode())
        self.permitted(self.a, message=replaced['old_message'], verdict='D',
                       guard=('beta',))
        self.grant_parities(self.a)
        # The neighbour observed nothing: its request counter moved by the
        # recorded pre-replacement delta only, and its sinks are untouched.
        # Poll the counter twice with no suite action between: a delta on
        # an idle counter is guest-intrinsic (retry or polling code), not
        # suite traffic, and the failure record names it as such.
        idle_probe = self.app(self.b)
        time.sleep(1.0)
        idle_after = self.app(self.b)
        self.assertEqual(idle_after['requests'], idle_probe['requests'],
                         f'neighbor counter moved while idle: '
                         f'{idle_probe["requests"]} -> {idle_after["requests"]}, '
                         f'last={idle_after["last"]!r}')
        neighbor = idle_after
        self.assertEqual(neighbor['requests'], beta_requests,
                         f'neighbor moved: last={neighbor["last"]!r} '
                         f'at {neighbor["requests"]} vs {beta_requests}')
        # One suite-intended data-path call to the neighbour. Its staging rides
        # the neighbour's own vulnerable app, so every planned body is one
        # counted request: the counter must move by exactly the plan — never
        # more (duplicate dispatch), never a foreign body (route leak) — with
        # the app trail (issue #192) identifying each counted request by
        # content, in send order. The suffix comparison assumes the window
        # outgrows the six-entry trail: this plan is always 7+ bodies (the
        # operation message is ~250 bytes, so staging alone is 7); a shorter
        # future caller must poll the trail per sub-window instead.
        plan = self.permitted(self.b)
        post_beta = self.app(self.b)['requests']
        trail = self.trail(self.b)
        seen = [step[1] for step in trail['e']]
        self.assertEqual(post_beta - beta_requests, len(plan),
                         f'neighbor requests moved by '
                         f'{post_beta - beta_requests} for {len(plan)} planned '
                         f'exchanges; trail={trail!r}')
        self.assertEqual(seen, [body.decode()[:64] for body in plan][-len(seen):],
                         'neighbour app counted bodies the suite did not send')
        replaced['beta_requests_before'] = beta_requests
        replaced['beta_requests_after'] = post_beta
        replaced['beta_request_plan'] = len(plan)
        self.record('replacement_scratch_generation', **replaced)

    def test_replacement_never_disturbs_the_neighbour_workload(self):
        for instance in [self.a, self.b]:
            self.compromise(instance)
            self.stage(instance, '/scratch/l', containment.LIBRARY.encode())
        # Alpha works before and after beta's replacement.
        # A beta-identity message from alpha must be denied even before
        # the replacement.
        self.permitted(self.a, message=self.operation(self.b),
                       principal='beta', cid=4, verdict='D', guard=('alpha',))
        self.permitted(self.a)
        pre_alpha = self.app(self.a)
        pre_alpha['checkpoint'] = 'pre'
        replaced = self.replacement(self.b, 'beta', 4)
        self.assertEqual(self.app(self.b, b'sentinel'), b'')
        self.scratch_is_empty(self.b, ['/scratch/l'])
        # Alpha's authority and effects are untouched by beta's replacement:
        # the counter moves by exactly the suite's own planned exchanges for
        # the one operation (its staging rides alpha's app — issue #192
        # accounting), with the trail identifying every counted request by
        # content, in send order.
        plan = self.permitted(self.a)
        observed_alpha = self.app(self.a)
        trail = self.trail(self.a)
        seen = [step[1] for step in trail['e']]
        self.assertEqual(observed_alpha['requests'] - pre_alpha['requests'], len(plan),
                         f'neighbor requests moved by '
                         f'{observed_alpha["requests"] - pre_alpha["requests"]} for '
                         f'{len(plan)} planned exchanges; trail={trail!r}')
        self.assertEqual(seen, [body.decode()[:64] for body in plan][-len(seen):],
                         'neighbour app counted bodies the suite did not send')
        replaced['alpha_request_plan'] = len(plan)
        # The replacement's fresh identity re-runs its parities.
        self.stage(self.b, '/scratch/l', containment.LIBRARY.encode())
        self.grant_parities(self.b)
        replaced['alpha_requests_before'] = pre_alpha['requests']
        replaced['alpha_requests_after'] = self.app(self.a)['requests']
        self.record('replacement_neighbor_continuity', **replaced)

    def test_stale_generation_messages_are_denied_on_both_sides(self):
        for instance in [self.a, self.b]:
            self.compromise(instance)
            self.stage(instance, '/scratch/l', containment.LIBRARY.encode())
        old_alpha = self.operation(self.a)
        replaced = self.replacement(self.a, 'alpha', 3)
        old_beta = self.operation(self.b)
        # After either replacement, a message minted under a stale
        # generation must be denied — both cross-principal forgeries and
        # the workload's own old record. The replacement left a fresh
        # scratch (pinned by the sentinel check); re-stage the attacker
        # library like tests 1 and 2, or the op include fails as a PHP
        # fatal error and the probe degrades into a 502 (issue #192).
        self.assertEqual(self.app(self.a, b'sentinel'), b'')
        self.stage(self.a, '/scratch/l', containment.LIBRARY.encode())
        self.stage(self.a, '/scratch/o', old_alpha.encode())
        self.permitted(self.a, message=old_alpha, verdict='D')
        self.permitted(self.b, message=old_alpha, principal='alpha', cid=3,
                       verdict='D')
        self.permitted(self.a, message=old_beta, verdict='D', guard=('beta',))
        # The raw-exchange lane frames each old message under the alpha
        # binding through the #13 bridge(). The grant-mode gateway denies
        # with the literal DENIED bytes, which the bridge reads as not-a-
        # reply and fails closed on (exits unsuccessfully, empty stdout) -
        # so the lane's honest shape is the failure tuple, and the denial
        # itself is evidenced by the gateway's own accounting: two more
        # denied, none dispatched. (The op-include lane prints D on either
        # an empty or a literal DENIED reply for the same reason.)
        before = self.a[1].stats()
        for payload in [old_alpha, old_beta]:
            self.assertEqual(self.bridge(self.a, payload, principal='alpha', cid=3),
                             (1, b''))
        # gateway.denied also advances on every deny site inside the
        # endpoint, while the top-level rejected advances on every deny
        # but not on connect failures - so the deltas pin the policy
        # deny locus together with the byte-identical permitted() lane
        # that preceded them.
        after = self.a[1].stats()
        self.assertEqual((after['gateway']['denied'], after['rejected'],
                          after['gateway']['dispatched'],
                          after['gateway']['completed'],
                          after['gateway']['failed']),
                         (before['gateway']['denied'] + 2,
                          before['rejected'] + 2,
                          before['gateway']['dispatched'],
                          before['gateway']['completed'],
                          before['gateway']['failed']))
        self.permitted(self.a)
        self.record('stale_generation_denials',
                    old_alpha_generation=replaced['old_generation'],
                    new_alpha_generation=replaced['new_generation'],
                    stale_denied=True)


def main():
    launch.OUTPUT.mkdir(parents=True, exist_ok=True)
    path = launch.OUTPUT / 'issue045-report.json'
    path.unlink(missing_ok=True)
    launch.prerequisites()
    # Namespace discipline matching the sibling suites: the host-side
    # probe addresses the #18-derived TrapSet binds are assigned only
    # inside the private netns the CI step creates with unshare --net;
    # binding them without these assignments fails with EADDRNOTAVAIL.
    namespace = outbound.isolate_targets()
    subprocess.run(['ip', 'addr', 'add', '203.0.113.7/32', 'dev', 'lo'], check=True)
    subprocess.run(['ip', '-6', 'addr', 'add', '2001:db8::1/128', 'dev', 'lo', 'nodad'], check=True)
    assets = launch.verify_assets()
    rce_build = verify_rce()
    gateway_build = verify_gateway()
    ingress_build = verify_ingress()
    outbound_build = verify_outbound()
    names = ['test_replacement_discards_scratch_and_reallocates_the_generation',
             'test_replacement_never_disturbs_the_neighbour_workload',
             'test_stale_generation_messages_are_denied_on_both_sides']
    result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(ReplacementTests(name) for name in names))
    report = dict(issue='045', commit=subprocess.check_output(
        ['git', 'rev-parse', 'HEAD'], cwd=launch.ROOT, text=True).strip(),
        timestamp=datetime.now(timezone.utc).isoformat(), kernel=platform.release(),
        tests_run=result.testsRun, failures=len(result.failures), errors=len(result.errors),
        skipped=len(result.skipped), assets=assets, rce_build=rce_build,
        gateway_build=gateway_build, ingress_build=ingress_build,
        outbound_build=outbound_build, namespace=namespace, observations=OBSERVATIONS,
        containment_probes=containment.PROBES, machines=launch.RECORDS,
        ingress_lifecycle=ingress.LIFECYCLES,
        diagnostics=[containment.redact(s) for _, s in result.failures + result.errors],
        scope='atomic workload replacement in the fixture stack: scratch discard, '
              'generation reallocation and grant parities; not an escape-prevention '
              'or production-admission claim')
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    # Six guest lifetimes: three scenarios, each replacing one workload,
    # each replacement closing its machine cleanly (digest chain equal at
    # every stop through the #10 close requirement).
    complete = len(launch.RECORDS) == 9 and all(
        machine['boot_observed'] and machine['cleanup_verified']
        and machine['root_sha256_before'] == machine['root_sha256_after_stop']
        and machine['root_fd_access_modes'] == [0]
        for machine in launch.RECORDS)
    print(f'issue 045: {result.testsRun - len(result.failures) - len(result.errors)}/'
          f'{result.testsRun} scenarios; machines complete={complete}; report {path}')
    for index, diagnostic in enumerate(report['diagnostics']):
        print(f'replacement failure {index}:\n{diagnostic[-2500:]}', file=sys.stderr)
    return 0 if result.wasSuccessful() and result.testsRun == 3 and not result.skipped \
        and complete and len(OBSERVATIONS) == 3 else 1


if __name__ == '__main__':
    try:
        with launch.handle_interrupts():
            sys.exit(main())
    except launch.HarnessInterrupted as error:
        print(f'harness interrupted: {error}', file=sys.stderr)
        sys.exit(1)
