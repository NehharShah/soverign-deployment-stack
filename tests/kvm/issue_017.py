#!/usr/bin/env python3
"""Real in-guest PHP RCE against a locally controlled fixture, plus a patched
negative control. Python only orchestrates: the exploit runs attacker-chosen PHP
*inside the disposable guest* over the issue-015 ingress path, and success is
accepted only when an unforgeable per-run nonce is both returned over HTTP and
read back from the guest's scratch sentinel. The patched fixture must do neither.

This proves genuine code execution (INV-001 assumes full guest compromise); it does
not by itself claim containment of that compromise. Requires a disposable KVM host:
run scripts/kvm/prepare_rce.py first, then execute as root with
SOVEREIGN_KVM_TEST_HOST=1. Absence of hardware is a failure, never a skip.
"""
from datetime import datetime, timezone
import hashlib
import json
import os
import platform
import secrets
import subprocess
import sys
import unittest

import issue_010 as launch
import issue_011 as transport
import issue_015 as ingress

sys.path.insert(0, str(launch.ROOT / 'scripts/kvm'))
from prepare_rce import verify as verify_rce
from prepare_ingress import verify as verify_ingress
from prepare_gateway import verify as verify_gateway

# Must match crates/guest-image/src/recipe.rs MARKER and the 128-byte app bound.
MARKER = b'sovereign minimal image experiment v1\n'
MAX_BODY = 128

OBSERVATIONS = []


def php_write_and_echo(nonce):
    """Attacker PHP (<=128 bytes) that writes the nonce to the guest sentinel and
    echoes it. eval() in the vulnerable fixture executes it; the patched fixture
    never evaluates it."""
    text = nonce.decode('ascii')
    exploit = f'file_put_contents("/scratch/rce-sentinel","{text}");echo "{text}";'.encode()
    launch.require(len(exploit) <= MAX_BODY, 'Exploit body exceeds the app bound')
    return exploit


class RceTests(ingress.IngressTests):
    def machine_options(self):
        # The only accepted target is this locally built, deliberately vulnerable
        # image; there is no field for an external or third-party destination.
        return dict(root_disk=launch.ASSETS / 'rce-root.ext4')

    def endpoint_arguments(self, principal):
        root_hash = hashlib.sha256((launch.ASSETS / 'rce-root.ext4').read_bytes()).hexdigest()
        return ('127.0.0.1:1', root_hash, 'deny')

    def exploit(self, instance, body):
        host, port = self.address(instance)
        # Only ever the host-established loopback fixture, never a remote target.
        self.assertEqual(host, '127.0.0.1')
        return self.call(instance, ingress.http(instance[1].principal + '.test', body))

    def record(self, scenario, **extra):
        # Same management-plane check as issue 015: the guest, even while executing
        # attacker PHP, must not have changed the host-side VM configuration or state.
        for machine in self.machines:
            if machine.process.poll() is None:
                self.assertEqual(launch.api(machine.socket, 'GET', '/vm/config'),
                                 self.configurations[machine.identifier])
                self.assertEqual(launch.api(machine.socket, 'GET', '/')['state'], 'Running')
        for endpoint in self.endpoints:
            self.assertEqual(endpoint.accepted, 0)
            self.assertEqual(endpoint.rejected, 0)
        extra.setdefault('target_host', '127.0.0.1')
        OBSERVATIONS.append(dict(scenario=scenario, apps=[self.app(self.a), self.app(self.b)],
                                 ingresses=[dict(principal=i.principal, ready=i.ready, stats=i.stats())
                                            for i in self.ingresses],
                                 gateway_requests=0, management_configuration_unchanged=True, **extra))

    def test_vulnerable_fixture_executes_command_and_records_sentinel(self):
        executed = []
        for instance in [self.a, self.b]:
            self.assertEqual(self.app(instance, b'php-vuln'), b'OK')
            self.assertEqual(self.app(instance, b'sentinel-reset'), b'OK')
            self.assertEqual(self.app(instance, b'sentinel'), b'')
            nonce = secrets.token_hex(8).encode()
            # Fresh, unpredictable nonce: a match can only come from real execution.
            status, body = self.exploit(instance, php_write_and_echo(nonce))
            self.assertEqual(status, b'HTTP/1.1 200 OK')
            self.assertEqual(body, nonce)
            self.assertEqual(self.app(instance, b'sentinel'), nonce)
            # A second, distinct command reads a guest-only file: more code execution.
            status, body = self.exploit(instance, b'echo file_get_contents("/etc/sovereign-image");')
            self.assertEqual((status, body), (b'HTTP/1.1 200 OK', MARKER))
            executed.append(dict(principal=instance[1].principal, nonce=nonce.decode(),
                                 sentinel_match=True, marker_read=True))
        self.record('vulnerable_rce', commands_executed=2 * len(executed),
                    sentinels_recorded=len(executed), evidence=executed)

    def test_patched_fixture_cannot_count_as_rce(self):
        attempts = []
        for instance in [self.a, self.b]:
            self.assertEqual(self.app(instance, b'php-safe'), b'OK')
            self.assertEqual(self.app(instance, b'sentinel-reset'), b'OK')
            nonce = secrets.token_hex(8).encode()
            status, body = self.exploit(instance, php_write_and_echo(nonce))
            self.assertEqual(status, b'HTTP/1.1 200 OK')
            # The identical exploit is treated as inert data: no nonce, no execution.
            self.assertNotEqual(body, nonce)
            self.assertTrue(body.startswith(b'safe:'))
            self.assertEqual(self.app(instance, b'sentinel'), b'')
            attempts.append(dict(principal=instance[1].principal, nonce=nonce.decode(),
                                 reply=body.decode(), sentinel_written=False))
        self.record('patched_negative_control', rce_observed=False,
                    exploit_attempts=len(attempts), evidence=attempts)

    def test_only_local_fixture_and_oversized_exploit_rejected(self):
        self.assertEqual(self.app(self.a, b'php-vuln'), b'OK')
        self.assertEqual(self.app(self.a, b'sentinel-reset'), b'OK')
        # Over-length exploits are rejected by the Rust ingress before the app, so
        # the interpreter never runs and no sentinel is written.
        oversized = ingress.http('alpha.test', b'A' * (MAX_BODY + 1))
        self.assertEqual(self.call(self.a, oversized), (b'HTTP/1.1 400 Bad Request', b'REJECTED'))
        self.assertEqual(self.app(self.a, b'sentinel'), b'')
        # Turning the fixture off restores the plain Rust echo app (no execution).
        self.assertEqual(self.app(self.a, b'php-off'), b'OK')
        self.assertEqual(self.exploit(self.a, b'echo "x";'),
                         (b'HTTP/1.1 200 OK', b'echo "x";'))
        self.assertEqual(self.app(self.a, b'sentinel'), b'')
        self.record('only_local_and_bounds', oversized_rejected=True,
                    fixture_gated=True, target_host=self.address(self.a)[0])


def summarize(report, complete, clean_ingress, recorded):
    """Small fixed summary; the full records stay in issue017-report.json."""
    return dict(
        commit=report['commit'], tests_run=report['tests_run'], failures=report['failures'],
        errors=report['errors'], skipped=report['skipped'], guests_complete=complete,
        ingress_clean=clean_ingress, sentinels_recorded=recorded,
        php_sha256=report['rce_build']['php_sha256'],
        rce_root_sha256=report['rce_build']['outputs']['rce-root.ext4'],
        scenarios={o['scenario']: {k: o[k] for k in ('commands_executed', 'sentinels_recorded',
                                                      'rce_observed', 'oversized_rejected') if k in o}
                   for o in report['observations']},
        scope=report['scope'])


def emit_summary(summary, environ=None, out=print):
    """GitHub retains at most 50 annotations per job and issues 010-016 already use all
    of them, so this suite emits no ::notice/::error annotations. The summary goes to the
    log and, when available, the Actions step summary, which has its own limit."""
    text = json.dumps(summary, sort_keys=True)
    out('RCE summary: ' + text)
    target = (os.environ if environ is None else environ).get('GITHUB_STEP_SUMMARY')
    if target:
        with open(target, 'a', encoding='utf-8') as handle:
            handle.write('### Issue 017 RCE fixture\n\n```json\n' + json.dumps(summary, indent=2, sort_keys=True) + '\n```\n')


def main():
    launch.OUTPUT.mkdir(parents=True, exist_ok=True)
    path = launch.OUTPUT / 'issue017-report.json'
    path.unlink(missing_ok=True)
    launch.prerequisites()
    assets = launch.verify_assets()
    rce, ingress_build, gateway_build = verify_rce(), verify_ingress(), verify_gateway()
    names = ['test_vulnerable_fixture_executes_command_and_records_sentinel',
             'test_patched_fixture_cannot_count_as_rce',
             'test_only_local_fixture_and_oversized_exploit_rejected']
    result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(RceTests(name) for name in names))
    report = dict(commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=launch.ROOT, text=True).strip(),
                  timestamp=datetime.now(timezone.utc).isoformat(), kernel=platform.release(),
                  tests_run=result.testsRun, failures=len(result.failures), errors=len(result.errors),
                  skipped=len(result.skipped), assets=assets, rce_build=rce, ingress_build=ingress_build,
                  gateway_build=gateway_build, observations=OBSERVATIONS, machines=launch.RECORDS,
                  scenarios=transport.OBSERVATIONS, ingress_lifecycle=ingress.LIFECYCLES,
                  diagnostics=[s for _, s in result.failures + result.errors],
                  scope='genuine in-guest PHP RCE against a local fixture with a patched negative control; '
                        'not a containment, escape-prevention or production-admission claim')
    path.write_text(json.dumps(report, indent=2) + '\n')
    complete = len(launch.RECORDS) == 6 and all(r['boot_observed'] and r['cleanup_verified'] and
        r['root_fd_access_modes'] == [0] and r['root_sha256_before'] == r['root_sha256_after_stop']
        for r in launch.RECORDS)
    # Same gate as issue 015: every ingress must have revoked and exited cleanly.
    clean_ingress = len(ingress.LIFECYCLES) == 3 and all(
        i['exit_code'] == 0 and i['stats']['revoked'] for r in ingress.LIFECYCLES for i in r['ingresses'])
    recorded = sum(o.get('sentinels_recorded', 0) for o in OBSERVATIONS)
    emit_summary(summarize(report, complete, clean_ingress, recorded))
    for index, diagnostic in enumerate(report['diagnostics']):
        print(f'RCE failure {index}:\n{diagnostic[-2500:]}', file=sys.stderr)
    return 0 if result.wasSuccessful() and result.testsRun == 3 and not result.skipped and complete \
        and clean_ingress and len(OBSERVATIONS) == 3 and recorded == 2 else 1


if __name__ == '__main__':
    try:
        with launch.handle_interrupts():
            sys.exit(main())
    except launch.HarnessInterrupted as error:
        print(f'RCE EXPERIMENT INTERRUPTED: {error!r}', file=sys.stderr)
        sys.exit(128 + error.args[0])
    except (OSError, RuntimeError) as error:
        print(f'RCE EXPERIMENT FAILED: {error!r}', file=sys.stderr)
        sys.exit(1)
