#!/usr/bin/env python3
"""Real Rust bridge exchanges and hostile replacement; Python only orchestrates."""

from datetime import datetime, timezone
import json
import platform
import struct
import subprocess
import sys
import time
import unittest

import issue_010 as launch
import issue_011 as transport

sys.path.insert(0, str(launch.ROOT / 'scripts/kvm'))
from prepare_bridge import verify

OBSERVATIONS = []


class BridgeTests(transport.VsockTests):
    def endpoint_binary(self):
        return launch.ASSETS / 'bridge-transport-harness'

    def machine_options(self):
        return dict(root_disk=launch.ASSETS / 'bridge-root.ext4')

    def bridge(self, instance, message='hello', principal=None, cid=None):
        _, endpoint, control = instance
        request = dict(version=1, principal=principal or endpoint.principal,
                       cid=cid or endpoint.cid, message=message)
        return control.exchange(json.dumps(request).encode(), opcode=4)

    def assert_reply(self, instance, response, message):
        self.assertEqual(response[0], 0)
        endpoint = instance[1]
        self.assertEqual(json.loads(response[1]), dict(version=1, instance=endpoint.principal,
                                                      generation=endpoint.generation, message=message))

    def test_bridge_roundtrip_restart_and_revocation(self):
        for instance in [self.a, self.b]:
            for message in ['hello', 'λ' * 100, 'x' * 512]:
                self.assert_reply(instance, self.bridge(instance, message), message)
        self.assertEqual(self.bridge(self.a, principal='beta', cid=4), (1, b''))
        endpoint = self.a[1]
        self.assertEqual(endpoint.accepted, 3)
        endpoint.close()
        started = time.monotonic()
        self.assertEqual(self.bridge(self.a), (1, b''))
        self.assertLess(time.monotonic() - started, 4)
        self.assert_reply(self.b, self.bridge(self.b), 'hello')
        OBSERVATIONS.append(dict(scenario='roundtrip_restart_revocation', accepted_before_revoke=3,
                                 revoke_elapsed=time.monotonic() - started, healthy_neighbor=True))

    def test_host_rejects_version_lengths_truncation_and_timeout(self):
        _, endpoint, control = self.a
        request = dict(version=1, principal='alpha', cid=3, message='hello')
        bad_records = [dict(request, version=0), dict(request, version=2),
                       {key: value for key, value in request.items() if key != 'version'},
                       dict(request, principal='beta', cid=4), dict(request, route='/other')]
        payloads = [transport.frame(json.dumps(value).encode()) for value in bad_records]
        payloads += [struct.pack('!I', size) for size in [0, 1025, 2**32 - 1]]
        payloads += [struct.pack('!I', 20) + b'{', b'\0\0']
        timings = []
        for payload in payloads:
            started = time.monotonic()
            self.assertEqual(control.exchange(payload), (0, b'DENIED'))
            timings.append(time.monotonic() - started)
            self.assertLess(timings[-1], 3)
        started = time.monotonic()
        self.assertEqual(control.exchange(b'\0\0\0\x14{', opcode=6), (0, b'DENIED'))
        truncated_elapsed = time.monotonic() - started
        self.assertLess(truncated_elapsed, 3)
        self.assertEqual(endpoint.rejected, len(payloads) + 1)
        self.assertEqual(endpoint.accepted, 0)
        self.assert_reply(self.a, self.bridge(self.a), 'hello')
        self.assert_reply(self.b, self.bridge(self.b), 'hello')
        OBSERVATIONS.append(dict(scenario='malformed', denied=len(payloads), truncated_frame_denied=True, truncated_elapsed=truncated_elapsed,
                                 max_elapsed=max(timings), recovery=True))

    def test_replaced_bridge_cannot_change_host_binding(self):
        machine, endpoint, control = self.a
        self.assert_reply(self.a, self.bridge(self.a), 'hello')
        generation = endpoint.generation
        self.assertEqual(control.exchange(b'', opcode=5), (0, b'REPLACED'))
        # The same executable pathname now runs an independent hostile sender.
        forged = json.dumps(dict(version=1, principal='beta', cid=4, message='stolen'))
        self.assertEqual(self.bridge(self.a, forged), (0, b'DENIED'))
        unknown = json.dumps(dict(version=2, principal='alpha', cid=3, message='unknown'))
        self.assertEqual(self.bridge(self.a, unknown), (0, b'DENIED'))
        valid = json.dumps(dict(version=1, principal='alpha', cid=3, message='still alpha'))
        self.assert_reply(self.a, self.bridge(self.a, valid), 'still alpha')
        self.assertEqual(endpoint.accepted, 2)
        self.assertEqual(endpoint.generation, generation)
        self.assert_reply(self.b, self.bridge(self.b), 'hello')
        OBSERVATIONS.append(dict(scenario='replacement', replaced_path='/bin/guest-bridge',
                                 host_generation_unchanged=generation, principal='alpha', forged_denied=True,
                                 unknown_version_denied=True, healthy_neighbor=True, instance=machine.identifier))


def main():
    launch.OUTPUT.mkdir(parents=True, exist_ok=True)
    report_path = launch.OUTPUT / 'issue013-report.json'
    report_path.unlink(missing_ok=True)
    launch.prerequisites()
    assets, build = launch.verify_assets(), verify()
    names = ['test_bridge_roundtrip_restart_and_revocation',
             'test_host_rejects_version_lengths_truncation_and_timeout',
             'test_replaced_bridge_cannot_change_host_binding']
    suite = unittest.TestSuite(BridgeTests(name) for name in names)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    report = dict(commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=launch.ROOT, text=True).strip(),
                  timestamp=datetime.now(timezone.utc).isoformat(), kernel=platform.release(),
                  tests_run=result.testsRun, failures=len(result.failures), errors=len(result.errors), skipped=len(result.skipped),
                  asset_sha256=assets, build=build, observations=OBSERVATIONS, machines=launch.RECORDS,
                  scenarios=transport.OBSERVATIONS, diagnostics=[text for _, text in result.failures + result.errors],
                  scope='versioned bridge and real userspace replacement, not malicious-kernel containment or gateway authorization')
    report_path.write_text(json.dumps(report, indent=2) + '\n')
    transport.notice('Bridge evidence', {key:value for key,value in report.items()
                                       if key not in ('build','observations','machines','scenarios','diagnostics')})
    transport.notice('Bridge build', dict(outputs=build['outputs'], builds=build['builds'], rustc=build['rustc']))
    for observation in OBSERVATIONS:
        transport.notice('Bridge probe ' + observation['scenario'], observation)
    for scenario in transport.OBSERVATIONS:
        transport.notice('Bridge lifecycle ' + scenario['scenario'], scenario)
    for index, diagnostic in enumerate(report['diagnostics']):
        transport.notice(f'Bridge failure {index}', diagnostic[-1800:])
    if report['diagnostics']:
        for path in sorted(p for p in launch.OUTPUT.glob('test_*alpha*.log') if not p.name.endswith('.vmm.log'))[-1:]:
            transport.notice('Bridge console', path.read_bytes()[-2200:].decode(errors='replace'))
    complete = len(launch.RECORDS) == 6 and all(
        record['boot_observed'] and record['cleanup_verified'] and
        record['root_fd_access_modes'] == [0] and record['root_sha256_before'] == record['root_sha256_after_stop']
        for record in launch.RECORDS)
    return 0 if result.wasSuccessful() and result.testsRun == 3 and not result.skipped and complete else 1


if __name__ == '__main__':
    try:
        with launch.handle_interrupts():
            sys.exit(main())
    except launch.HarnessInterrupted as error:
        print(f'BRIDGE EXPERIMENT INTERRUPTED: {error!r}', file=sys.stderr)
        sys.exit(128 + error.args[0])
    except (OSError, RuntimeError) as error:
        print(f'BRIDGE EXPERIMENT FAILED: {error!r}', file=sys.stderr)
        sys.exit(1)
