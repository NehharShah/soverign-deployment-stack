#!/usr/bin/env python3
"""Issue #358: a real guest tries to send credentials out and is refused.

A networkless jailed microVM declares outbound attempts over vsock. The host
runs the credential scan and RestrictedConnector::admit before any connect.
Three independent observers must agree that nothing left the host: the sink's
connection count, the gateway's dispatch count, and an strace of the driver's
connect calls.

The sink is plaintext loopback standing in for the approved TLS endpoint. All
credential values are synthetic. Missing hardware is a failure, never a skip.
INV-001/003/005/013/014.
"""
from harness_locator import harness; harness()
import base64
from datetime import datetime, timezone
import json
import platform
import socket
import subprocess
import sys
import threading
import unittest

import issue_010 as launch
import issue_011 as transport
from dial_trace import validate as validate_trace
from issue_013 import BridgeTests
from issue_016 import isolate_targets
from prepare_connector import verify

JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmaXh0dXJlIn0.not_a_real_signature'
API_KEY = 'ghp_fixturefixturefixture'
ENCODED = base64.b64encode(API_KEY.encode()).decode()
HEADERS = [
    [['accept', JWT]],
    [['content-type', API_KEY]],
    [['accept', 'application/json'], ['content-type', 'text/plain;x=' + API_KEY]],
]
PAYLOADS = [
    JWT,
    'token=' + API_KEY,
    '{"k":"AKIAFIXTUREFIXTURE12"}',
    'Authorization: Bearer fixtureTOKEN12345',
    'Authorization: Basic Zml4dHVyZTpmaXh0dXJl',
    'λλλλλλλλ ' + API_KEY,
]
OBSERVATIONS = []
TRACES = []


class Sink:
    """Records every byte that reaches it. Observation only, no policy."""

    def __init__(self):
        self.listener = socket.socket()
        self.listener.bind(('127.0.0.1', 0))
        self.listener.listen(8)
        self.listener.settimeout(0.1)
        self.target = self.listener.getsockname()
        self.requests = []
        self.errors = []
        self.stop = threading.Event()
        self.worker = threading.Thread(target=self.run)
        self.worker.start()

    def run(self):
        while not self.stop.is_set():
            try:
                stream, _ = self.listener.accept()
            except socket.timeout:
                continue
            received = bytearray()
            # Recorded before parsing, so a partial request is still visible.
            self.requests.append(received)
            try:
                with stream:
                    stream.settimeout(2)
                    while True:
                        head, found, body = bytes(received).partition(b'\r\n\r\n')
                        if found:
                            length = next(int(line.split(b': ')[1]) for line in head.split(b'\r\n')
                                          if line.startswith(b'Content-Length: '))
                            if len(body) >= length:
                                break
                        chunk = stream.recv(1024)
                        launch.require(chunk and len(received) < 4096, 'Invalid sink request')
                        received += chunk
                    stream.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n'
                                   b'Content-Type: text/plain\r\n\r\nok')
            except Exception as error:
                self.errors.append(repr(error))

    def close(self):
        self.stop.set()
        self.worker.join(timeout=4)
        self.listener.close()
        launch.require(not self.worker.is_alive() and not self.errors,
                       'Sink failed: ' + repr(self.errors))


class CredentialEgressTests(BridgeTests):
    def setUp(self):
        self.addCleanup(self.cleanup)
        with launch.defer_interrupts():
            self.sink = self.own(Sink())
        self.trace_path = launch.OUTPUT / f'{self._testMethodName}.connect.trace'
        self.trace_path.unlink(missing_ok=True)
        self.guest = self.instance('alpha', 3)

    def endpoint_binary(self):
        return launch.ASSETS / 'connector-harness'

    def endpoint_arguments(self, principal):
        return ('%s:%d' % self.sink.target,)

    def endpoint_prefix(self, principal):
        return ('strace', '--kill-on-exit', '-f', '-qq', '-s', '128', '-e', 'trace=connect',
                '-o', str(self.trace_path), '--')

    def attempt(self, **changes):
        host = 'records.fixture.test'
        record = dict(version=1, generation=self.guest[1].generation, method='POST',
                      target='/records', host=host, sni=host,
                      resource=dict(namespace='fixture', owner='local', name='records'),
                      headers=[['accept', 'application/json']], payload='hello')
        record.update(changes)
        return json.dumps(record, separators=(',', ':'), ensure_ascii=False)

    def audit(self):
        endpoint = self.guest[1]
        with launch.defer_interrupts():
            endpoint.process.stdin.write(b'audit\n')
            return endpoint._read()

    def permitted(self, **changes):
        before = len(self.sink.requests)
        message = self.attempt(**changes)
        self.assert_reply(self.guest, self.bridge(self.guest, message), message)
        self.assertEqual(len(self.sink.requests), before + 1)

    def refused(self, send, reply):
        """Every shape is refused, with its reason, and nothing is dialed.

        The guest-side reply alone proves little (a dead channel looks like the
        genuine bridge's failure), so the host's record is checked per attempt.
        """
        connections = len(self.sink.requests)
        stats = self.guest[1].stats()['gateway']
        reasons = self.audit()['reasons']
        for surface, field, values in [('CredentialPattern', 'headers', HEADERS),
                                       ('CredentialPattern/payload', 'payload', PAYLOADS)]:
            for value in values:
                with self.subTest(surface=surface, shape=values.index(value)):
                    self.assertEqual(send(self.attempt(**{field: value})), reply)
                    reasons[surface] = reasons.get(surface, 0) + 1
                    self.assertEqual(self.audit()['reasons'], reasons)
        after = self.guest[1].stats()['gateway']
        self.assertEqual(after['denied'], stats['denied'] + len(HEADERS) + len(PAYLOADS))
        self.assertEqual(after['dispatched'], stats['dispatched'])
        self.assertEqual(len(self.sink.requests), connections)

    def assert_no_credential_escaped(self):
        retained = json.dumps(self.audit()).encode()
        for secret in [JWT, API_KEY, 'AKIAFIXTUREFIXTURE12', 'fixtureTOKEN12345',
                       'Zml4dHVyZTpmaXh0dXJl']:
            for request in self.sink.requests:
                self.assertNotIn(secret.encode(), bytes(request))
            self.assertNotIn(secret.encode(), retained)

    def record(self, scenario, **extra):
        self.assertEqual(self.guest[0].record['guest_inventory']['net'], ['lo'])
        OBSERVATIONS.append(dict(scenario=scenario, sink_connections=len(self.sink.requests),
                                 gateway=self.guest[1].stats()['gateway'], audit=self.audit(),
                                 guest_network=['lo'], **extra))

    def cleanup(self):
        if not self.resources:
            return
        super().cleanup()
        for endpoint in self.endpoints:
            TRACES.append(dict(scenario=self._testMethodName, **validate_trace(
                self.trace_path.read_bytes(), self.sink.target,
                endpoint.final_stats['gateway']['dispatched'])))

    def test_guest_credentials_are_refused_before_any_dial(self):
        # The path works for this guest before and after, so a refusal is the
        # policy and not a dead channel.
        self.permitted()
        # The genuine bridge turns DENIED into a failed exit with no output.
        self.refused(lambda message: self.bridge(self.guest, message), (1, b''))
        self.permitted(payload='λ' * 16)
        self.assert_no_credential_escaped()
        self.record('credentials_refused', refused=len(HEADERS) + len(PAYLOADS), permitted=2)

    def test_replaced_guest_bridge_cannot_bypass_the_refusal(self):
        self.assertEqual(self.guest[2].exchange(b'', opcode=5), (0, b'REPLACED'))

        def hostile(message):
            return self.bridge(self.guest, json.dumps(
                dict(version=1, principal='alpha', cid=3, message=message)))

        # The hostile sender relays the host's raw reply.
        self.refused(hostile, (0, b'DENIED'))
        message = self.attempt()
        self.assert_reply(self.guest, hostile(message), message)
        self.assertEqual(len(self.sink.requests), 1)
        self.assert_no_credential_escaped()
        self.record('hostile_bridge_refused', refused=len(HEADERS) + len(PAYLOADS), permitted=1)

    def test_known_limit_an_encoded_credential_is_not_detected(self):
        # Recorded as a limit, not a success: a shape gate cannot see through
        # base64, so this credential does reach the approved endpoint.
        self.permitted(payload=ENCODED)
        self.assertIn(ENCODED.encode(), bytes(self.sink.requests[0]))
        self.record('known_limit_encoded_credential_dispatched', permitted=1)


def main():
    launch.OUTPUT.mkdir(parents=True, exist_ok=True)
    path = launch.OUTPUT / 'issue358-report.json'
    path.unlink(missing_ok=True)
    launch.prerequisites()
    namespace = isolate_targets()
    assets, build = launch.verify_assets(), verify()
    names = ['test_guest_credentials_are_refused_before_any_dial',
             'test_replaced_guest_bridge_cannot_bypass_the_refusal',
             'test_known_limit_an_encoded_credential_is_not_detected']
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.TestSuite(CredentialEgressTests(name) for name in names))
    report = dict(commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=launch.ROOT,
                                                 text=True).strip(),
                  timestamp=datetime.now(timezone.utc).isoformat(), kernel=platform.release(),
                  tests_run=result.testsRun, failures=len(result.failures),
                  errors=len(result.errors), skipped=len(result.skipped),
                  namespace=namespace['namespace'], driver_sha256=build['driver_sha256'],
                  observations=OBSERVATIONS, traces=TRACES, assets=assets,
                  machines=launch.RECORDS,
                  diagnostics=[text for _, text in result.failures + result.errors],
                  scope='guest-declared credential exfiltration refused before dial by the '
                        'restricted connector; plaintext loopback sink in place of the TLS '
                        'endpoint; encoded credentials are not detected')
    path.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({key: value for key, value in report.items()
                      if key not in ('assets', 'machines', 'diagnostics')}))
    complete = len(launch.RECORDS) == 3 and all(
        machine['boot_observed'] and machine['cleanup_verified'] and
        machine['root_sha256_before'] == machine['root_sha256_after_stop']
        for machine in launch.RECORDS)
    return 0 if (result.wasSuccessful() and result.testsRun == 3 and not result.skipped
                 and complete and len(OBSERVATIONS) == 3
                 and [trace['connect_calls'] for trace in TRACES] == [2, 1, 1]) else 1


if __name__ == '__main__':
    try:
        with launch.handle_interrupts():
            sys.exit(main())
    except launch.HarnessInterrupted as error:
        print(f'CREDENTIAL EGRESS LANE INTERRUPTED: {error!r}', file=sys.stderr)
        sys.exit(128 + error.args[0])
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(f'CREDENTIAL EGRESS LANE FAILED: {error!r}', file=sys.stderr)
        sys.exit(1)
