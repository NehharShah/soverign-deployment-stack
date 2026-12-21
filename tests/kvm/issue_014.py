#!/usr/bin/env python3
"""Real guest requests to the Rust gateway; Python sink only observes effects."""

from datetime import datetime, timezone
import hashlib
import json
import platform
import socket
import struct
import subprocess
import sys
import threading
import time
import unittest

import issue_010 as launch
import issue_011 as transport
from issue_013 import BridgeTests
from probe_io import receive_frame

sys.path.insert(0, str(launch.ROOT / 'scripts/kvm'))
from prepare_gateway import verify

OBSERVATIONS = []


class Sink:
    """Locally controlled record-and-echo target, without any policy evaluation."""
    def __init__(self):
        self.listener = socket.socket()
        self.listener.bind(('127.0.0.1', 0))
        self.listener.listen(8)
        self.listener.settimeout(0.1)
        self.address = '127.0.0.1:' + str(self.listener.getsockname()[1])
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.connections = 0
        self.effects = []
        self.errors = []
        self.mode = 'echo'
        self.worker = threading.Thread(target=self.run)
        self.worker.start()

    def run(self):
        try:
            while not self.stop.is_set():
                try:
                    stream, _ = self.listener.accept()
                except socket.timeout:
                    continue
                with stream:
                    stream.settimeout(2)
                    with self.lock:
                        self.connections += 1
                    payload = receive_frame(stream)
                    with self.lock:
                        self.effects.append(hashlib.sha256(payload).hexdigest())
                        mode = self.mode
                    if mode == 'echo':
                        stream.sendall(transport.frame(payload))
                    elif mode != 'drop-reply':
                        raise RuntimeError('Unknown sink fixture mode')
        except BaseException as error:
            self.errors.append(repr(error))

    def snapshot(self):
        with self.lock:
            return dict(connections=self.connections, effects=len(self.effects), payload_sha256=list(self.effects))

    def close(self):
        self.stop.set()
        self.worker.join(timeout=4)
        self.listener.close()
        launch.require(not self.worker.is_alive() and not self.errors, 'Sink failed: ' + repr(self.errors))


class GatewayTests(BridgeTests):
    def setUp(self):
        with launch.defer_interrupts():
            self.sink = self.own(Sink())
        self.grants = dict(alpha='grant', beta='grant')
        if self._testMethodName == 'test_missing_authority_and_permitted_effects':
            self.grants['beta'] = 'deny'
        super().setUp()

    def endpoint_binary(self):
        return launch.ASSETS / 'gateway-harness'

    def endpoint_arguments(self, principal):
        root_hash = hashlib.sha256((launch.ASSETS / 'bridge-root.ext4').read_bytes()).hexdigest()
        return (self.sink.address, root_hash, self.grants[principal])

    def operation(self, instance, **changes):
        record = dict(version=1, generation=instance[1].generation, capability='record',
                      operation='fixture.record', resource=dict(namespace='fixture', owner='local', name='records'),
                      payload='hello')
        record.update(changes)
        return json.dumps(record, separators=(',', ':'))

    def permitted(self, instance, **changes):
        message = self.operation(instance, **changes)
        before = self.sink.snapshot()
        self.assert_reply(instance, self.bridge(instance, message), message)
        after = self.sink.snapshot()
        self.assertEqual(after['connections'], before['connections'] + 1)
        self.assertEqual(after['effects'], before['effects'] + 1)
        self.assertEqual(after['payload_sha256'][-1], hashlib.sha256(json.loads(message)['payload'].encode()).hexdigest())

    def denied(self, instance, message=None, **claims):
        before = self.sink.snapshot()
        message = self.operation(instance) if message is None else message
        request = dict(version=1, principal=instance[1].principal, cid=instance[1].cid, message=message)
        request.update(claims)
        self.assertEqual(instance[2].exchange(transport.frame(json.dumps(request).encode())), (0, b'DENIED'))
        self.assertEqual(self.sink.snapshot(), before)

    def record(self, scenario, **extra):
        OBSERVATIONS.append(dict(scenario=scenario, sink=self.sink.snapshot(),
                                 endpoints=[dict(principal=endpoint.principal, generation=endpoint.generation,
                                                 ready=endpoint.ready, stats=endpoint.stats()) for endpoint in self.endpoints], **extra))

    def test_missing_authority_and_permitted_effects(self):
        self.denied(self.b)
        self.denied(self.b, principal='alpha', cid=3)
        self.denied(self.a, 'hello')
        self.assertIsNone(self.b[1].ready['policy_digest'])
        self.assertEqual(len(self.a[1].ready['policy_digest']), 64)
        self.assertEqual(self.sink.snapshot()['connections'], 0)
        for payload in ['hello', 'λ' * 32, 'x' * 64]:
            self.permitted(self.a, payload=payload)
        self.assertEqual(self.sink.snapshot()['effects'], 3)
        self.record('missing_authority', denied_without_connections=3)

    def test_forged_claims_unknown_capability_and_parser_failure(self):
        self.denied(self.a, principal='beta', cid=4)
        self.denied(self.a, principal='beta')
        self.denied(self.a, cid=4)
        self.denied(self.a, version=2)
        with socket.socket(socket.AF_UNIX) as alternate:
            alternate.settimeout(2)
            alternate.connect(str(self.a[1].path))
            self.assertEqual(receive_frame(alternate), b'DENIED')
        base = json.loads(self.operation(self.a))
        messages = []
        for changes in [dict(capability='unknown'), dict(operation='fixture.delete'), dict(version=2),
                        dict(generation=self.b[1].generation), dict(payload='x' * 65), dict(payload='λ' * 33),
                        dict(payload=''), dict(destination='http://169.254.169.254'), dict(evidence='VERIFIED')]:
            messages.append(json.dumps(dict(base, **changes), separators=(',', ':')))
        for key in ['namespace', 'owner', 'name']:
            messages.append(json.dumps(dict(base, resource=dict(base['resource'], **{key: 'other'}))))
        for key in base:
            messages.append(json.dumps({k: v for k, v in base.items() if k != key}))
        messages += ['{} {}', 'not json', self.operation(self.a).replace('{', '{"version":1,', 1)]
        for message in messages:
            self.denied(self.a, message)
        malformed = [struct.pack('!I', n) for n in [0, 1025, 2**32 - 1]]
        malformed += [b'\0\0', struct.pack('!I', 20) + b'{', transport.frame(b'\xff')]
        for payload in malformed:
            self.assertEqual(self.a[2].exchange(payload), (0, b'DENIED'))
        self.assertEqual(self.sink.snapshot()['connections'], 0)
        denied = self.a[1].stats()['gateway']['denied']
        self.assertEqual(denied, 5 + len(messages) + len(malformed))
        self.permitted(self.a)
        self.permitted(self.b)
        self.assertEqual(self.sink.snapshot()['effects'], 2)
        self.record('hostile_inputs', denied_without_connections=denied)

    def test_bridge_replacement_revocation_and_reused_cid(self):
        self.permitted(self.a)
        old = self.operation(self.a)
        old_generation = self.a[1].generation
        self.assertEqual(self.a[2].exchange(b'', opcode=5), (0, b'REPLACED'))
        before = self.sink.snapshot()
        forged = json.dumps(dict(version=1, principal='beta', cid=4, message=self.operation(self.b)))
        self.assertEqual(self.bridge(self.a, forged), (0, b'DENIED'))
        self.assertEqual(self.sink.snapshot(), before)
        raw = json.dumps(dict(version=1, principal='alpha', cid=3, message=old))
        self.assert_reply(self.a, self.bridge(self.a, raw), old)
        self.assertEqual(self.sink.snapshot()['effects'], before['effects'] + 1)
        self.a[1].close()
        before = self.sink.snapshot()
        self.assertEqual(self.bridge(self.a, raw), (1, b''))
        self.assertEqual(self.sink.snapshot(), before)
        with launch.defer_interrupts():
            for resource in reversed(self.a):
                self.resources.remove(resource)
                resource.close()
        replacement = self.instance('alpha', 3)
        self.assertNotEqual(replacement[1].generation, old_generation)
        self.denied(replacement, old)
        self.permitted(replacement)
        self.permitted(self.b)
        self.assertEqual(self.sink.snapshot()['effects'], 4)
        self.record('replacement_revocation_reuse', old_generation=old_generation,
                    new_generation=replacement[1].generation, replaced_path='/bin/guest-bridge')

    def test_upstream_failure_preserves_effect_accounting_without_retry(self):
        with self.sink.lock:
            self.sink.mode = 'drop-reply'
        message = self.operation(self.a)
        payload = transport.claim('alpha', 3, message)
        started = time.monotonic()
        self.assertEqual(self.a[2].exchange(payload), (0, b'FAILED'))
        self.assertLess(time.monotonic() - started, 4)
        self.assertEqual(self.sink.snapshot()['connections'], 1)
        self.assertEqual(self.sink.snapshot()['effects'], 1)
        stats = self.a[1].stats()['gateway']
        self.assertEqual(stats, dict(denied=0, dispatched=1, completed=0, failed=1))
        with self.sink.lock:
            self.sink.mode = 'echo'
        self.permitted(self.b)
        self.permitted(self.a)
        self.assertEqual(self.sink.snapshot()['effects'], 3)
        self.record('upstream_failure', no_automatic_retry=True, failed_request_effects=1)


def main():
    launch.OUTPUT.mkdir(parents=True, exist_ok=True)
    report_path = launch.OUTPUT / 'issue014-report.json'
    report_path.unlink(missing_ok=True)
    launch.prerequisites()
    assets, build = launch.verify_assets(), verify()
    names = ['test_missing_authority_and_permitted_effects',
             'test_forged_claims_unknown_capability_and_parser_failure',
             'test_bridge_replacement_revocation_and_reused_cid',
             'test_upstream_failure_preserves_effect_accounting_without_retry']
    result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(GatewayTests(name) for name in names))
    report = dict(commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=launch.ROOT, text=True).strip(),
                  timestamp=datetime.now(timezone.utc).isoformat(), kernel=platform.release(),
                  tests_run=result.testsRun, failures=len(result.failures), errors=len(result.errors), skipped=len(result.skipped),
                  asset_sha256=assets, build=build, observations=OBSERVATIONS, machines=launch.RECORDS,
                  scenarios=transport.OBSERVATIONS, diagnostics=[text for _, text in result.failures + result.errors],
                  scope='host-accepted local fixture authority and userspace attack probes; no production connector, approval or malicious-kernel claim')
    report_path.write_text(json.dumps(report, indent=2) + '\n')
    transport.notice('Gateway evidence', {k:v for k,v in report.items() if k not in ('build','observations','machines','scenarios','diagnostics')})
    transport.notice('Gateway build', {k:v for k,v in build.items() if k != 'inputs'})
    for observation in OBSERVATIONS:
        transport.notice('Gateway probe ' + observation['scenario'], observation)
    for scenario in transport.OBSERVATIONS:
        transport.notice('Gateway lifecycle ' + scenario['scenario'], scenario)
    for index, diagnostic in enumerate(report['diagnostics']):
        transport.notice(f'Gateway failure {index}', diagnostic[-2500:])
    complete = len(launch.RECORDS) == 9 and all(
        r['boot_observed'] and r['cleanup_verified'] and r['root_fd_access_modes'] == [0]
        and r['root_sha256_before'] == r['root_sha256_after_stop'] for r in launch.RECORDS)
    return 0 if result.wasSuccessful() and result.testsRun == 4 and not result.skipped and complete and len(OBSERVATIONS) == 4 else 1


if __name__ == '__main__':
    try:
        with launch.handle_interrupts():
            sys.exit(main())
    except launch.HarnessInterrupted as error:
        print(f'GATEWAY EXPERIMENT INTERRUPTED: {error!r}', file=sys.stderr)
        sys.exit(128 + error.args[0])
    except (OSError, RuntimeError) as error:
        print(f'GATEWAY EXPERIMENT FAILED: {error!r}', file=sys.stderr)
        sys.exit(1)
