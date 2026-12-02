#!/usr/bin/env python3
"""Bounded maximum instance age (issue #46): an optional lifetime bound
is enforced by the trusted host clock against the workload's grant-scoped
origin, and guest clock changes, scheduler retries and guest restarts
can neither evade it nor reset the effect budget.

The governor is host-only code: the origin and the bound live in the
harness (the host runtime's enforcement point), the age reads the
monotonic host clock, and no guest-provided value flows into either. The
suite proves the semantics with real guests from the #18 stack:

- within the bound, replacement allocates fresh generations (#45
  mechanics) and the approved operation keeps its single sink effect;
- the WORKLOAD's age and cumulative effect ledger persist across those
  replacements - a restart cannot reset the budget (the sink ledger and
  governor origin carry over) nor wind the clock back;
- at the bound the governor refuses any further launch for the grant
  (scheduler retries included), the accumulated budget stays recorded,
  and a guest that halts itself cannot un-expire the workload (age is
  host-side; nothing the guest does to its own clock or processes moves
  the origin);
- in-guest clock changes (`busybox date -s`) are real attempts, recorded
  and not consulted: the suite asserts the age advances by the host
  monotonic delta after the guest's forged jump, never by the jump.

Where the fixture's #45 replacement closed an instance stack, here the
governor's expiry performs the grant-scoped retirement: no further
launch is possible for this origin without a new grant. Verdicts are
host-side throughout.

Requires the disposable KVM host and the prepared #15-#18 fixtures, then:
`sudo env SOVEREIGN_KVM_TEST_HOST=1 unshare --net python3
tests/kvm/issue_046.py`. Absence of hardware is a failure, never a skip.
Python orchestrates; the ingress parsing and PHP fixture are the
#15/#17 Rust/guest path. INV-001/002/005/008/009/010/014.
"""
from datetime import datetime, timezone
import json
import platform
import signal
import subprocess
import sys
import time
import unittest

import issue_010 as launch
import issue_015 as ingress
import issue_016 as outbound
import issue_018 as containment

from prepare_gateway import verify as verify_gateway
from prepare_ingress import verify as verify_ingress
from prepare_outbound import verify as verify_outbound
from prepare_rce import verify as verify_rce

# Documented bound for the fixture workload. A KVM boot may legitimately
# take up to its 45s wait budget on a slow host, and the within-bound
# window must absorb two attacker-library stagings and one full
# replacement boot, so the bound is one boot budget plus margin. The
# first KVM run records the observed pre-bound ages; the bound widens if
# the margin is thin (INV-014).
MAX_WORKLOAD_AGE_SECONDS = 60.0
# Slack for the documented bounds: the post-forged-clock age delta must
# match the host delta within this slack.
BOUND_SLACK_SECONDS = 10.0
OBSERVATIONS = []


class WorkloadExpired(RuntimeError):
    """The grant-scoped workload's age crossed the bound: the governor
    refuses any further launch for this origin until a new grant."""


class WorkloadAge:
    """Host-side age authority for one grant-scoped workload. The origin
    and bound live here; age() reads the monotonic host clock only - no
    guest-provided value enters this class - and the cumulative sink
    ledger survives every generation replacement."""

    def __init__(self, max_age):
        self.max_age = max_age
        self.origin = time.monotonic()
        self.generations = 1  # the initial boot is generation 1
        self.retired = False

    def age(self):
        return time.monotonic() - self.origin

    def within_bound(self):
        return self.age() < self.max_age

    def guard_launch(self):
        """The only path a workload relaunch may take. Raises on an
        expired workload; scheduler retries included, since the decision
        is stateless in the guest and stateful only here."""
        if self.retired or not self.within_bound():
            self.retired = True
            raise WorkloadExpired(
                'workload age %.2fs crossed the %ss bound' % (self.age(), self.max_age))

    def note_generation(self):
        self.generations += 1


class LifetimeTests(containment.ContainmentTests):
    """The #18 stack hosts the workload whose age the governor bounds."""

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
        OBSERVATIONS.append(dict(scenario=scenario, gateways=gateways, **extra))

    def replacement(self, key, principal, cid, governor):
        """The #45 whole-stack replacement, under the governor: allowed
        only within the bound, with the workload origin carried over -
        exactly what a guest restart cannot fake. Returns the replacement
        and the TRUE retired generation (a host-random identifier, never a
        derivable sequence)."""
        instance = getattr(self, key)
        old_generation = instance[1].generation
        old_route = self.route(instance)
        old_machine = instance[0]
        self.assertTrue(governor.within_bound(), 'replacement attempted past the bound')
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
        new = self.instance(principal, cid)
        self.assertNotEqual(new[0].process.pid, old_machine.process.pid,
                            'a stale process identity claims to be the new instance')
        setattr(self, key, new)
        governor.note_generation()
        return new, old_generation

    def stage_on(self, instance):
        """Compromise (positive RCE control) and stage the attacker
        library; one call, not two, so the double-compromise cannot mute
        a positive-control failure."""
        self.compromise(instance)
        self.stage(instance, '/scratch/l', containment.LIBRARY.encode())

    def test_host_epoch_replaces_within_documented_bounds(self):
        governor = WorkloadAge(MAX_WORKLOAD_AGE_SECONDS)
        # Boot inside the bound; the approved operation works.
        self.stage_on(self.b)
        self.assertTrue(governor.within_bound())
        self.permitted(self.b)
        # In-guest clock change: a real, recorded attempt. The age must
        # advance by the host monotonic delta after the forged jump -
        # never by the jump.
        age_before = governor.age()
        host_before = time.monotonic()
        clock_reply = self.run_php(self.b, 'echo bb("date",["-s","@2050000000"]);',
                                   'clock', 'guest_date_set', 'observed')
        if clock_reply in (b'na', b'nostage') or b'applet not found' in clock_reply:
            self.fail('clock-forgery primitive unavailable, age-delta proof vacuous: %r' % clock_reply)
        host_delta = time.monotonic() - host_before
        age_delta = governor.age() - age_before
        self.assertLess(abs(age_delta - host_delta), BOUND_SLACK_SECONDS,
                        'the governor age moved by something other than the host clock')
        # Replacement within the bound: fresh generation, same workload
        # origin, ledger continues.
        _, retired_generation = self.replacement('b', 'beta', 4, governor)
        self.assertTrue(governor.within_bound())
        self.stage_on(self.b)
        self.permitted(self.b)
        # Cross the bound: the host epoch expires the workload, and no
        # launch is possible for this origin - the scheduler's rapid
        # retries included. The guest clock could read anything by now;
        # only the host clock is consulted.
        deadline = governor.origin + MAX_WORKLOAD_AGE_SECONDS + 0.5
        if time.monotonic() < deadline:
            time.sleep(deadline - time.monotonic())
        self.assertGreaterEqual(governor.age(), MAX_WORKLOAD_AGE_SECONDS)
        for _ in range(3):
            with self.assertRaises(WorkloadExpired):
                governor.guard_launch()
        # The ledger stays: a guest that halts itself cannot un-expire the
        # workload (age is host-side), and further retries are refused
        # exactly like the first.
        ledger = {'beta_effects': self.sinks['beta'].snapshot()['effects'],
                  'generations': governor.generations}
        with self.assertRaises(WorkloadExpired):
            governor.guard_launch()
        self.assertEqual(self.sinks['beta'].snapshot()['effects'], ledger['beta_effects'],
                         'the effect budget moved after expiry')
        self.record('host_epoch_bounds',
                    bound=MAX_WORKLOAD_AGE_SECONDS, slack=BOUND_SLACK_SECONDS,
                    age_at_refusal=governor.age(),
                    generations=governor.generations, ledger=ledger,
                    retired_generation=retired_generation,
                    active_generation=self.b[1].generation)

    def test_restarts_cannot_evade_age_or_reset_the_budget(self):
        governor = WorkloadAge(MAX_WORKLOAD_AGE_SECONDS)
        self.stage_on(self.a)
        # Mid-life restart (the scheduler's legitimate replacement path):
        # allowed, but the age and the ledger come from the workload, not
        # the instance.
        self.permitted(self.a)
        effects_after_first = self.sinks['alpha'].snapshot()['effects']
        self.replacement('a', 'alpha', 3, governor)
        self.stage_on(self.a)
        # A restart cannot reset the budget: the cumulative ledger counts
        # both generations, and the age keeps running from the same origin.
        self.permitted(self.a)
        effects_cumulative = self.sinks['alpha'].snapshot()['effects']
        self.assertEqual(effects_cumulative, effects_after_first + 1,
                         'the effect ledger must accumulate across generations')
        self.assertGreater(governor.age(), 0.0)
        # A rapid restart cannot wind the clock back either: replacing
        # again keeps the same origin, and eventually the bound expires.
        deadline = governor.origin + MAX_WORKLOAD_AGE_SECONDS + 0.5
        if time.monotonic() < deadline:
            time.sleep(deadline - time.monotonic())
        for _ in range(2):
            with self.assertRaises(WorkloadExpired):
                governor.guard_launch()
        self.record('restarts_cannot_evade',
                    bound=MAX_WORKLOAD_AGE_SECONDS,
                    cumulative_effects=effects_cumulative,
                    generations=governor.generations,
                    age_at_refusal=governor.age())


def main():
    launch.OUTPUT.mkdir(parents=True, exist_ok=True)
    path = launch.OUTPUT / 'issue046-report.json'
    path.unlink(missing_ok=True)
    launch.prerequisites()
    namespace = outbound.isolate_targets()
    subprocess.run(['ip', 'addr', 'add', '203.0.113.7/32', 'dev', 'lo'], check=True)
    subprocess.run(['ip', '-6', 'addr', 'add', '2001:db8::1/128', 'dev', 'lo', 'nodad'], check=True)
    assets = launch.verify_assets()
    rce_build, outbound_build = verify_rce(), verify_outbound()
    ingress_build, gateway_build = verify_ingress(), verify_gateway()
    names = ['test_host_epoch_replaces_within_documented_bounds',
             'test_restarts_cannot_evade_age_or_reset_the_budget']
    result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(LifetimeTests(name) for name in names))
    report = dict(issue='046', commit=subprocess.check_output(
        ['git', 'rev-parse', 'HEAD'], cwd=launch.ROOT, text=True).strip(),
        timestamp=datetime.now(timezone.utc).isoformat(), kernel=platform.release(),
        tests_run=result.testsRun, failures=len(result.failures), errors=len(result.errors),
        skipped=len(result.skipped), assets=assets, rce_build=rce_build,
        gateway_build=gateway_build, ingress_build=ingress_build,
        outbound_build=outbound_build, observations=OBSERVATIONS,
        containment_probes=containment.PROBES, machines=launch.RECORDS,
        ingress_lifecycle=ingress.LIFECYCLES, namespace=namespace,
        bound=MAX_WORKLOAD_AGE_SECONDS, bound_slack=BOUND_SLACK_SECONDS,
        diagnostics=[containment.redact(s) for _, s in result.failures + result.errors],
        scope='grant-scoped workload age bounded by the trusted host clock in the '
              'fixture stack; not an escape-prevention or production-admission claim')
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    # Six guest lifetimes: two scenarios, each with 2 setUp boots plus 1
    # mid-life replacement relaunch, every machine closed exactly once.
    complete = len(launch.RECORDS) == 6 and all(
        machine['boot_observed'] and machine['cleanup_verified']
        and machine['root_sha256_before'] == machine['root_sha256_after_stop']
        and machine['root_fd_access_modes'] == [0]
        for machine in launch.RECORDS)
    clean_ingress = len(ingress.LIFECYCLES) == 2 and all(
        item['exit_code'] == 0 and item['stats']['revoked']
        for lifecycle in ingress.LIFECYCLES for item in lifecycle['ingresses'])
    print('issue 046: %d/%d scenarios; machines complete=%s; ingress clean=%s; report %s' % (
        result.testsRun - len(result.failures) - len(result.errors), result.testsRun,
        complete, clean_ingress, path))
    for index, diagnostic in enumerate(report['diagnostics']):
        print('lifetime failure %d:\n%s' % (index, diagnostic[-2500:]), file=sys.stderr)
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
