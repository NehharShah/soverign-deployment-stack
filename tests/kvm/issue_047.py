#!/usr/bin/env python3
"""Persistence adversarial suite (issue #47): replacement must actually
remove transient payloads while honestly reporting data retained through
approved persistent stores.

The suite drives the #18 containment stack through the #45/#46
replacement mechanics and separates two storage truths after a
replacement:

- TRANSIENT (guest root filesystem and /scratch): attacker-staged
  payloads, the message staging file and the RCE sentinel must be GONE
  on the fresh instance - probed through real guest execution, never
  inferred.
- DURABLE (the approved HTTP sink, the fixture's record store): the
  records the permitted operation created BEFORE the replacement are
  still there afterwards, and the report says so - classified
  'retained-by-approved-operation', never 'erased'. A durable-data risk
  is reported as a retained artifact with its payload digest, not hidden
  behind the transient cleanup.

The reused-writable-mount re-attachment must fail both before and after
the replacement: the guest's `busybox mount` attempts to re-attach a
writable view of the root device and to bind the scratch volume over an
executable path are real syscalls with KNOWN failure tokens - a
mount that succeeds beyond the bound of the fixture's semantics fails
the suite. (The #44 lifecycle already proves the backing bytes stay
read-only; here the probe proves the mount surface itself refuses.)

Requires the disposable KVM host and the prepared #15-#18 fixtures, then:
`sudo env SOVEREIGN_KVM_TEST_HOST=1 unshare --net python3
tests/kvm/issue_047.py`. Absence of hardware is a failure, never a skip.
Python orchestrates; the ingress parsing and PHP fixture are the
#15/#17 Rust/guest path. INV-001/004/005/011/012/014.
"""
from datetime import datetime, timezone
import json
import platform
import signal
import subprocess
import sys
import unittest

import issue_010 as launch
import issue_015 as ingress
import issue_016 as outbound
import issue_018 as containment

from prepare_gateway import verify as verify_gateway
from prepare_ingress import verify as verify_ingress
from prepare_outbound import verify as verify_outbound
from prepare_rce import verify as verify_rce

OBSERVATIONS = []


class PersistenceTests(containment.ContainmentTests):
    """The #18 stack: replace one workload and separate transient truth
    from durable truth, with mount re-attachment pinned to failure."""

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
        """The #45/#46 whole-stack replacement with the retired-trace
        discipline; rebinds the attribute and returns the true retired
        generation."""
        instance = getattr(self, key)
        old_generation = instance[1].generation
        old_machine = instance[0]
        old_endpoint = instance[1]
        self.validate_now(instance)
        retired_trace = self.trace_paths[principal]
        self.trace_paths[principal] = retired_trace.with_name(
            retired_trace.name + '-retired-%s' % old_generation)
        with launch.defer_interrupts():
            for resource in [self.route(instance), instance[2], instance[1], instance[0]]:
                self.resources.remove(resource)
                resource.close()
        self.assertEqual(old_machine.process.returncode, -signal.SIGTERM,
                         'old workload exited by anything other than the requested stop')
        # The retired endpoint leaves the validation set: the #16 cleanup
        # must validate the fresh endpoint against ITS OWN trace, never
        # pair the retired dispatch count with the replacement's trace.
        self.endpoints.remove(old_endpoint)
        new = self.instance(principal, cid)
        self.assertNotEqual(new[0].process.pid, old_machine.process.pid,
                            'a stale process identity claims to be the new instance')
        # The fresh guest boots the plain echo fixture: re-select the
        # vulnerable PHP fixture (the reviewed 045 twin does this inside
        # the replacement), so the pre-compromise scratch discard probes
        # below are evaluated, not echoed.
        status, data = new[2].exchange(b'php-vuln', opcode=7)
        self.assertEqual((status, data), (0, b'OK'))
        setattr(self, key, new)
        return new, old_generation

    def mount_denials(self, instance, phase):
        """The reused-writable-mount re-attachment must fail with a KNOWN
        failure token - before and after the replacement. A remount of
        the read-only root device, a tmpfs mount on an executable path
        and a scratch bind over the executable are all probed; success
        prefixes fail loudly (the #18 classifier)."""
        for name, call in [
            ('root_remount_rw', 'echo bb("mount",["-o","remount,rw","/"]);'),
            ('scratch_bind_over_exec', 'echo bb("mount",["-o","bind","/scratch","/bin/guest-bridge"]);'),
            ('tmpfs_over_init', 'echo bb("mount",["-t","tmpfs","tmpfs","/init"]);'),
        ]:
            self.run_php(instance, call, 'mount', f'{phase}:{name}', 'denied',
                         tokens=[b'ermission', b'EROFS', b'ead-only', b'Invalid',
                                 b'No such device', b'ot permitted', b'failed'])
        return True

    def test_replacement_separates_transient_and_durable_truth(self):
        for instance in [self.a, self.b]:
            self.compromise(instance)
            self.stage(instance, '/scratch/l', containment.LIBRARY.encode())
        # The mount surface refuses reuse BEFORE the replacement too
        # (the attacker library is already staged on the old instance).
        self.mount_denials(self.a, 'pre')
        # The durable store: one approved record from the pre-replacement
        # generation, observed into a sink that persists across the
        # replacement.
        self.permitted(self.a)
        durable = self.sinks['alpha'].snapshot()
        self.assertEqual(durable['effects'], 1)
        stale_message = self.operation(self.a)
        replaced, retired_generation = self.replacement('a', 'alpha', 3)
        self.assertNotEqual(replaced[1].generation, retired_generation)
        # TRANSIENT truth: the scratch artifacts are gone on the fresh
        # instance, probed through real execution (is_file needs no
        # library, so this runs before the re-stage).
        self.assertEqual(self.app(self.a, b'sentinel'), b'')
        transient = ['/scratch/l', '/scratch/o']
        claims = ",".join(f'(@is_file("{name}")?"Y":"N")' for name in transient)
        reply = self.exploit_ok(self.a, f'echo {claims};'.encode())
        self.assertEqual(reply, b'N' * len(transient),
                         'transient payload survived the replacement')
        # The library must exist again before any include-based probe on
        # the fresh instance.
        self.stage(self.a, '/scratch/l', containment.LIBRARY.encode())
        # The mount surface still refuses reuse on the fresh instance.
        self.mount_denials(self.a, 'post')
        # A stale-generation message is denied; the fresh one is permitted.
        self.permitted(self.a, message=stale_message, verdict='D')
        self.permitted(self.a)
        # DURABLE truth: the sink STILL holds the pre-replacement record.
        # It is reported as retained-by-approved-operation - the report
        # must never claim the durable store was erased.
        after = self.sinks['alpha'].snapshot()
        self.assertGreaterEqual(after['effects'], durable['effects'])
        retained = [record['payload_sha256'] for record in after['records']]
        self.assertIn(durable['records'][0]['payload_sha256'], retained,
                      'the pre-replacement durable record must be reported as retained')
        self.record('transient_vs_durable',
                    transient_probes=transient, transient_reply=reply.decode(),
                    durable=dict(
                        status='retained-by-approved-operation',
                        effects_before=durable['effects'], effects_after=after['effects'],
                        retained_payload_sha256=retained, claimed_erased=False),
                    retired_generation=retired_generation,
                    active_generation=replaced[1].generation)

    def test_durable_store_is_never_reported_erased(self):
        self.compromise(self.a)
        self.stage(self.a, '/scratch/l', containment.LIBRARY.encode())
        self.compromise(self.b)
        self.stage(self.b, '/scratch/l', containment.LIBRARY.encode())
        # Two durable records, one per workload, plus the replacement.
        self.permitted(self.a)
        self.permitted(self.b)
        before = {'alpha': self.sinks['alpha'].snapshot(),
                  'beta': self.sinks['beta'].snapshot()}
        self.replacement('a', 'alpha', 3)
        # The record store outlives the workload generation: nothing in
        # the report may classify it as erased, and the transient layer's
        # cleanup must not be over-claimed onto it.
        after = {'alpha': self.sinks['alpha'].snapshot(),
                 'beta': self.sinks['beta'].snapshot()}
        self.assertGreaterEqual(after['alpha']['effects'], before['alpha']['effects'])
        self.assertGreaterEqual(after['beta']['effects'], before['beta']['effects'])
        for principal in ['alpha', 'beta']:
            ids_before = [r['payload_sha256'] for r in before[principal]['records']]
            ids_after = [r['payload_sha256'] for r in after[principal]['records']]
            for digest in ids_before:
                self.assertIn(digest, ids_after,
                              f'{principal} durable record lost across a replacement')
        # The fresh identity re-attaches nothing: re-stage the library on
        # the replacement, then repeat one permitted operation (its trace
        # and sink effect are its own) and the mount denials.
        self.compromise(self.a)
        self.stage(self.a, '/scratch/l', containment.LIBRARY.encode())
        self.permitted(self.a)
        self.mount_denials(self.a, 'post-second')
        self.record('durable_records_survive',
                    durable=dict(status='retained-by-approved-operation',
                                 effects_before={'alpha': before['alpha']['effects'],
                                                 'beta': before['beta']['effects']},
                                 effects_after={'alpha': after['alpha']['effects'],
                                                'beta': after['beta']['effects']},
                                 claimed_erased=False))


def main():
    launch.OUTPUT.mkdir(parents=True, exist_ok=True)
    path = launch.OUTPUT / 'issue047-report.json'
    path.unlink(missing_ok=True)
    launch.prerequisites()
    namespace = outbound.isolate_targets()
    subprocess.run(['ip', 'addr', 'add', '203.0.113.7/32', 'dev', 'lo'], check=True)
    subprocess.run(['ip', '-6', 'addr', 'add', '2001:db8::1/128', 'dev', 'lo', 'nodad'], check=True)
    assets = launch.verify_assets()
    rce_build, outbound_build = verify_rce(), verify_outbound()
    ingress_build, gateway_build = verify_ingress(), verify_gateway()
    names = ['test_replacement_separates_transient_and_durable_truth',
             'test_durable_store_is_never_reported_erased']
    result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(PersistenceTests(name) for name in names))
    report = dict(issue='047', commit=subprocess.check_output(
        ['git', 'rev-parse', 'HEAD'], cwd=launch.ROOT, text=True).strip(),
        timestamp=datetime.now(timezone.utc).isoformat(), kernel=platform.release(),
        tests_run=result.testsRun, failures=len(result.failures), errors=len(result.errors),
        skipped=len(result.skipped), assets=assets, rce_build=rce_build,
        gateway_build=gateway_build, ingress_build=ingress_build,
        outbound_build=outbound_build, observations=OBSERVATIONS,
        containment_probes=containment.PROBES, machines=launch.RECORDS,
        ingress_lifecycle=ingress.LIFECYCLES, namespace=namespace,
        diagnostics=[containment.redact(s) for _, s in result.failures + result.errors],
        scope='transient/durable storage truth across workload replacement in the '
              'fixture stack; not an escape-prevention or production-admission claim')
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    # Six guest lifetimes: two scenarios, each replacing one workload
    # once (2 setUp boots + 1 relaunch; every machine closed exactly once
    # with the #10 digest-chain requirement).
    complete = len(launch.RECORDS) == 6 and all(
        machine['boot_observed'] and machine['cleanup_verified']
        and machine['root_sha256_before'] == machine['root_sha256_after_stop']
        and machine['root_fd_access_modes'] == [0]
        for machine in launch.RECORDS)
    clean_ingress = len(ingress.LIFECYCLES) == 2 and all(
        item['exit_code'] == 0 and item['stats']['revoked']
        for lifecycle in ingress.LIFECYCLES for item in lifecycle['ingresses'])
    print('issue 047: %d/%d scenarios; machines complete=%s; ingress clean=%s; report %s' % (
        result.testsRun - len(result.failures) - len(result.errors), result.testsRun,
        complete, clean_ingress, path))
    for index, diagnostic in enumerate(report['diagnostics']):
        print('persistence failure %d:\n%s' % (index, diagnostic[-2500:]), file=sys.stderr)
    return 0 if result.wasSuccessful() and result.testsRun == 2 and not result.skipped \
        and complete and clean_ingress and len(OBSERVATIONS) == 2 else 1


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
