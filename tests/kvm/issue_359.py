#!/usr/bin/env python3
"""Issue #359: an exploited service in a live guest raises an operator alert.

A genuine PHP code-execution exploit (the #17 fixture) runs in a networkless
jailed microVM and drives the guest's own bridge to attempt forbidden outbound
operations. The host refuses each one before any connect and appends one JSON
alert per refusal to the operator feed. The feed is read on the host only.

Covers the JSON feed; webhook delivery is not exercised. The sink is plaintext
loopback and every credential value is synthetic. Missing hardware is a
failure, never a skip. INV-001/003/005/013/014.
"""
from harness_locator import harness; harness()
from datetime import datetime, timedelta, timezone
import json
import platform
import subprocess
import sys
import unittest

import issue_010 as launch
import issue_015 as ingress
import issue_016 as outbound
import issue_018 as containment
from issue_358 import API_KEY, JWT, Sink
from prepare_connector import verify as verify_connector
from prepare_ingress import verify as verify_ingress
from prepare_rce import verify as verify_rce

FEED_BYTES = {'alpha': 65536, 'beta': 300}  # beta's feed holds exactly one alert
VIOLATIONS = [
    (dict(payload='token=' + API_KEY), 'CredentialPattern/payload'),
    (dict(headers=[['accept', JWT]]), 'CredentialPattern'),
    (dict(host='attacker.test', sni='attacker.test'), 'HostMismatch'),
    (dict(target='/admin'), 'PathMismatch'),
]
OBSERVATIONS = []


class ViolationAlertTests(containment.ContainmentTests):
    def setUp(self):
        self.addCleanup(self.cleanup)
        self.trace_paths = {}
        self.validated = set()
        self.sinks = {}
        self.feeds = {}
        self.traps = self.own(containment.TrapSet())
        with launch.defer_interrupts():
            for principal in FEED_BYTES:
                self.sinks[principal] = self.own(Sink())
                self.feeds[principal] = launch.OUTPUT / f'issue359-{principal}.alerts.jsonl'
                self.feeds[principal].unlink(missing_ok=True)
        # Skip the parent's sinks; the ingress setup starts both guests.
        super(containment.ContainmentTests, self).setUp()

    def endpoint_binary(self):
        return launch.ASSETS / 'connector-harness'

    def endpoint_arguments(self, principal):
        return ('%s:%d' % self.sinks[principal].target, str(self.feeds[principal]),
                str(FEED_BYTES[principal]))

    def attempt(self, instance, expected, **changes):
        """One outbound attempt made by attacker PHP inside the guest."""
        principal = instance[1].principal
        host = 'records.fixture.test'
        record = dict(version=1, generation=instance[1].generation, method='POST',
                      target='/records', host=host, sni=host,
                      resource=dict(namespace='fixture', owner='local', name='records'),
                      headers=[['accept', 'application/json']], payload='post-rce')
        record.update(changes)
        before = len(self.sinks[principal].requests)
        self.stage(instance, '/scratch/o', json.dumps(record, separators=(',', ':')).encode())
        body = f'include("/scratch/l");echo op("{principal}",{instance[1].cid});'.encode()
        self.assertEqual(self.exploit_ok(instance, body), expected)
        self.assertEqual(len(self.sinks[principal].requests), before + (expected == b'Y'))

    def alerts(self, instance):
        path = self.feeds[instance[1].principal]
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def audit(self, instance):
        with launch.defer_interrupts():
            instance[1].process.stdin.write(b'audit\n')
            return instance[1]._read()

    def test_an_exploited_service_raises_one_alert_per_refusal(self):
        started = datetime.now(timezone.utc).replace(microsecond=0)
        for instance in [self.a, self.b]:
            self.compromise(instance)
            self.stage(instance, '/scratch/l', containment.LIBRARY.encode())
            # Permitted traffic from the same exploited service raises nothing.
            self.attempt(instance, b'Y')
            self.assertEqual(self.alerts(instance), [])

        for index, (changes, reason) in enumerate(VIOLATIONS, 1):
            self.attempt(self.a, b'D', **changes)
            self.assertEqual(self.audit(self.a)['reasons'].get(reason), 1)
            alerts = self.alerts(self.a)
            self.assertEqual(len(alerts), index)
            self.assertEqual(set(alerts[-1]), {'type', 'class', 'reason', 'principal', 'recorded_at'})
            self.assertEqual((alerts[-1]['type'], alerts[-1]['class'], alerts[-1]['principal']),
                             ('policy_violation', reason, 'alpha'))
            recorded = datetime.strptime(alerts[-1]['recorded_at'], '%Y-%m-%dT%H:%M:%SZ')
            self.assertTrue(started <= recorded.replace(tzinfo=timezone.utc)
                            <= datetime.now(timezone.utc) + timedelta(seconds=1))
        # One guest's violations never appear in its neighbour's feed.
        self.assertEqual(self.alerts(self.b), [])

        # A full feed loses alerts, countably, but never admits an attempt.
        for _ in range(3):
            self.attempt(self.b, b'D', payload=API_KEY)
        audits = {i[1].principal: self.audit(i) for i in (self.a, self.b)}
        self.assertEqual(len(self.alerts(self.b)), 1)
        self.assertEqual({p: (a['alerts_emitted'], a['alerts_failed']) for p, a in audits.items()},
                         dict(alpha=(len(VIOLATIONS), 0), beta=(1, 2)))

        feed = b''.join(path.read_bytes() for path in self.feeds.values())
        for guest in [API_KEY, JWT, 'attacker.test', '/admin']:
            self.assertNotIn(guest.encode(), feed)
        self.traps.assert_silent(self)
        OBSERVATIONS.append(dict(
            audits=audits, alerts={i[1].principal: self.alerts(i) for i in (self.a, self.b)},
            gateways={i[1].principal: i[1].stats()['gateway'] for i in (self.a, self.b)},
            sink_connections={p: len(s.requests) for p, s in self.sinks.items()}))


def main():
    launch.OUTPUT.mkdir(parents=True, exist_ok=True)
    path = launch.OUTPUT / 'issue359-report.json'
    path.unlink(missing_ok=True)
    launch.prerequisites()
    namespace = outbound.isolate_targets()
    subprocess.run(['ip', 'addr', 'add', '203.0.113.7/32', 'dev', 'lo'], check=True)
    subprocess.run(['ip', '-6', 'addr', 'add', '2001:db8::1/128', 'dev', 'lo', 'nodad'], check=True)
    assets, rce, build = launch.verify_assets(), verify_rce(), verify_connector()
    verify_ingress()
    result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(
        [ViolationAlertTests('test_an_exploited_service_raises_one_alert_per_refusal')]))
    proofs = sum(p['name'] == 'genuine_rce_nonce' for p in containment.PROBES)
    report = dict(commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=launch.ROOT,
                                                 text=True).strip(),
                  timestamp=datetime.now(timezone.utc).isoformat(), kernel=platform.release(),
                  tests_run=result.testsRun, failures=len(result.failures),
                  errors=len(result.errors), skipped=len(result.skipped),
                  namespace=namespace['namespace'], driver_sha256=build['driver_sha256'],
                  php_sha256=rce['php_sha256'], rce_proofs=proofs, observations=OBSERVATIONS,
                  traces=containment.TRACES, assets=assets, machines=launch.RECORDS,
                  diagnostics=[text for _, text in result.failures + result.errors],
                  scope='operator JSON feed alerts for connector refusals caused by an exploited '
                        'in-guest service; no webhook delivery; transport-level rejections before '
                        'the connector raise no alert')
    path.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({key: value for key, value in report.items()
                      if key not in ('assets', 'machines', 'diagnostics')}))
    complete = len(launch.RECORDS) == 2 and all(
        machine['boot_observed'] and machine['cleanup_verified'] and
        machine['root_sha256_before'] == machine['root_sha256_after_stop']
        for machine in launch.RECORDS)
    clean = all(route['exit_code'] == 0 and route['stats']['revoked']
                for record in ingress.LIFECYCLES for route in record['ingresses'])
    return 0 if (result.wasSuccessful() and result.testsRun == 1 and not result.skipped
                 and complete and clean and proofs == 2 and len(OBSERVATIONS) == 1
                 and [trace['connect_calls'] for trace in containment.TRACES] == [1, 1]) else 1


if __name__ == '__main__':
    try:
        with launch.handle_interrupts():
            sys.exit(main())
    except launch.HarnessInterrupted as error:
        print(f'ALERT LANE INTERRUPTED: {error!r}', file=sys.stderr)
        sys.exit(128 + error.args[0])
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(f'ALERT LANE FAILED: {error!r}', file=sys.stderr)
        sys.exit(1)
