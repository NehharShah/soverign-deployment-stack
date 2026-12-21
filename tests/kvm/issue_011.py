#!/usr/bin/env python3
"""Real two-guest vsock experiment. Requires root on a disposable KVM host."""

import json
from datetime import datetime, timezone
import os
import platform
import signal
import socket
import stat
import struct
import subprocess
import sys
import time
import unittest

import issue_010 as launch
from host_endpoint import Endpoint
from probe_io import MAX_FRAME, receive_exact, receive_frame

sys.path.insert(0, str(launch.ROOT / 'scripts/kvm'))
from prepare_vsock import verify  # noqa: E402

OBSERVATIONS = []


def frame(payload):
    return struct.pack('!I', len(payload)) + payload


def claim(principal, cid, message='hello', **extra):
    return frame(json.dumps(dict(version=1, principal=principal, cid=cid, message=message, **extra)).encode())


class Control:
    def __init__(self, machine):
        self.stream = socket.socket(socket.AF_UNIX)
        try:
            self.stream.settimeout(4)
            self.stream.connect(str(machine.jail / 'v.sock'))
            self.stream.sendall(b'CONNECT 7000\n')
            response = bytearray()
            deadline = time.monotonic() + 4
            while not response.endswith(b'\n') and len(response) < 32:
                response += receive_exact(self.stream, 1, deadline)
            fields = response.split()
            launch.require(len(fields) == 2 and fields[0] == b'OK' and fields[1].isdigit(),
                           'Invalid VMM vsock handshake')
        except BaseException:
            self.close()
            raise

    def exchange(self, payload, *, opcode=1, cid=2, port=7001, source=0):
        launch.require(len(payload) <= 2048, 'Control fixture payload too large')
        self.stream.settimeout(5)
        self.stream.sendall(struct.pack('!BIIII', opcode, cid, port, source, len(payload)) + payload)
        deadline = time.monotonic() + 5
        status, size = struct.unpack('!BI', receive_exact(self.stream, 5, deadline))
        launch.require(status in (0, 1) and size <= MAX_FRAME and (status == 0 or size == 0),
                       'Invalid control response')
        return status, receive_exact(self.stream, size, deadline)

    def close(self):
        self.stream.close()


class VsockTests(unittest.TestCase):
    def run(self, result=None):
        self.resources = []
        self.endpoints = []
        self.machines = []
        try:
            return super().run(result)
        except BaseException as interrupted:
            # unittest bypasses addCleanup on KeyboardInterrupt, including our
            # SIGINT/SIGTERM exception. Retain cancellation if teardown also fails.
            try:
                self.cleanup()
            except BaseException as cleanup_error:
                raise interrupted from cleanup_error
            raise

    def setUp(self):
        self.addCleanup(self.cleanup)
        self.a = self.instance('alpha', 3)
        self.b = self.instance('beta', 4)

    def own(self, resource):
        self.resources.append(resource)
        return resource

    def endpoint_binary(self):
        return launch.ASSETS / 'transport-harness'

    def endpoint_prefix(self, principal):
        return ()

    def endpoint_arguments(self, principal):
        return ()

    def machine_options(self):
        return dict(initrd=launch.ASSETS / 'vsock-initramfs.cpio')

    def instance(self, principal, cid):
        with launch.defer_interrupts():
            machine = self.own(launch.Machine(self._testMethodName + '-' + principal, cid=cid,
                                             **self.machine_options()))
            self.machines.append(machine)
        machine.name += '-' + machine.identifier[-8:]
        machine.record['scenario'] = machine.name
        machine.start()
        launch.wait_for(lambda: b'SOVEREIGN_011_READY' in
                        (launch.OUTPUT / f'{machine.name}.log').read_bytes(), 'Vsock fixture not ready')
        endpoint = self.own(Endpoint(machine.jail / 'v.sock_7001', principal, cid,
                                     machine.process.pid, 65534,
                                     binary=self.endpoint_binary(), extra_args=self.endpoint_arguments(principal),
                                     command_prefix=self.endpoint_prefix(principal)))
        endpoint.start()
        self.endpoints.append(endpoint)
        self.assertEqual(stat.S_IMODE(endpoint.path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(machine.base.stat().st_mode), 0o700)
        with launch.defer_interrupts():
            control = self.own(Control(machine))
        return machine, endpoint, control

    def cleanup(self):
        if not self.resources:
            return
        errors = []
        interruptions = []
        with launch.defer_interrupts():
            pending = list(reversed(self.resources))
            self.resources.clear()
            for resource in pending:
                try:
                    resource.close()
                except BaseException as error:
                    if isinstance(error, Exception):
                        errors.append(repr(error))
                    else:
                        # Machine.close has its own signal deferral. Its exit
                        # can propagate cancellation before this outer scope ends.
                        interruptions.append(error)
            OBSERVATIONS.append(dict(scenario=self._testMethodName, cleanup_errors=errors,
                                     machines=[{key: m.record.get(key) for key in
                                                ('id', 'boot_observed', 'cleanup_verified', 'exit_code',
                                                 'guest_inventory', 'root_fd_access_modes', 'root_sha256_before',
                                                 'root_sha256_after_stop')} for m in self.machines],
                                     endpoints=[dict(principal=e.principal, cid=e.cid,
                                                     generation=e.generation, pid=e.pid, uid=e.uid,
                                                     host_pid=e.process.pid,
                                                     host_exit_code=e.process.returncode,
                                                     accepted=e.accepted, rejected=e.rejected,
                                                     revoked=e.revoked,
                                                     socket_removed=not e.path.exists())
                                                for e in self.endpoints]))
            if interruptions:
                if errors:
                    raise interruptions[0] from RuntimeError('; '.join(errors))
                raise interruptions[0]
            launch.require(not errors, '; '.join(errors))

    def allowed(self, instance, message='hello', opcode=1):
        _, endpoint, control = instance
        status, response = control.exchange(claim(endpoint.principal, endpoint.cid, message), opcode=opcode)
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(response), dict(version=1, instance=endpoint.principal,
                                                    generation=endpoint.generation, message=message))

    def test_bounded_bidirectional_messages(self):
        for instance in [self.a, self.b]:
            self.allowed(instance, 'hello \u03bb\u0000guest')
            self.allowed(instance, 'x' * 512, opcode=2)
            self.allowed(instance, opcode=2)

    def test_forged_identity_and_alternate_routes(self):
        machine, endpoint, control = self.a
        other_machine, other_endpoint, _ = self.b
        for payload in [claim('beta', 3), claim('alpha', 4), claim('beta', 4),
                        claim('alpha', 3, endpoint=str(other_endpoint.path))]:
            self.assertEqual(control.exchange(payload), (0, b'DENIED'))
        for arguments in [dict(opcode=3, source=4), dict(cid=4), dict(port=7002)]:
            started = time.monotonic()
            self.assertEqual(control.exchange(claim('beta', 4), **arguments), (1, b''))
            self.assertLess(time.monotonic() - started, 4)
        # Even a trusted-host process able to reach the socket fails VMM identity binding.
        with socket.socket(socket.AF_UNIX) as alternate:
            alternate.settimeout(2)
            alternate.connect(str(other_endpoint.path))
            self.assertEqual(receive_frame(alternate), b'DENIED')
        # An unjailed process with the VMM UID cannot traverse another private base.
        code = ('import socket,sys\ns=socket.socket(socket.AF_UNIX)\n'
                'try: s.connect(sys.argv[1])\n'
                'except PermissionError: sys.exit(0)\n'
                'sys.exit(1)\n')
        result = subprocess.run(['setpriv', '--reuid=65534', '--regid=65534', '--clear-groups',
                                 sys.executable, '-c', code, str(other_endpoint.path)], timeout=3, check=False)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(other_endpoint.accepted, 0)
        self.assertNotEqual(machine.jail, other_machine.jail)
        self.assertNotEqual(endpoint.generation, other_endpoint.generation)
        self.allowed(self.a)
        self.allowed(self.b)

    def test_malformed_and_oversized_messages(self):
        _, endpoint, control = self.a
        for payload in [struct.pack('!I', 0), struct.pack('!I', 1025), struct.pack('!I', 2**32 - 1),
                        frame(b'not json'), frame(b'\xff'), struct.pack('!I', 20) + b'{',
                        claim('alpha', 3, 'x' * 513),
                        frame(b'{"version":1,"principal":"beta","principal":"alpha","cid":3,"message":"x"}')]:
            started = time.monotonic()
            self.assertEqual(control.exchange(payload), (0, b'DENIED'))
            self.assertLess(time.monotonic() - started, 3)
        self.assertEqual(endpoint.accepted, 0)
        self.allowed(self.a)
        self.allowed(self.b)

    def test_revocation_stale_paths_and_cid_reuse(self):
        machine, endpoint, control = self.a
        self.allowed(self.a)
        old_generation, old_path = endpoint.generation, endpoint.path
        with launch.defer_interrupts():
            endpoint.close()
        self.assertEqual(control.exchange(claim('alpha', 3), opcode=2), (1, b''))
        self.assertEqual(control.exchange(claim('alpha', 3)), (1, b''))
        self.allowed(self.b)
        with launch.defer_interrupts():
            for resource in [control, endpoint, machine]:
                self.resources.remove(resource)
                resource.close()
        with socket.socket(socket.AF_UNIX) as stale:
            with self.assertRaises(FileNotFoundError):
                stale.connect(str(old_path))
        replacement = self.instance('alpha', 3)
        self.assertNotEqual(replacement[1].generation, old_generation)
        self.assertNotEqual(replacement[1].path, old_path)
        with socket.socket(socket.AF_UNIX) as stale:
            with self.assertRaises(FileNotFoundError):
                stale.connect(str(old_path))
        self.assertEqual(replacement[2].exchange(claim('alpha', 3, generation=old_generation)), (0, b'DENIED'))
        self.allowed(replacement)
        self.allowed(self.b)


class CancellationTests(unittest.TestCase):
    def assert_clean_probe(self, probe, interrupted, result):
        self.assertIsNone(interrupted.__cause__, 'Cancellation masked a cleanup failure')
        self.assertFalse(result.errors or result.failures, 'Interrupted probe also failed')
        self.assertEqual(probe.resources, [])
        self.assertEqual(len(probe.machines), 2)
        for machine in probe.machines:
            self.assertTrue(machine.record['boot_observed'])
            self.assertTrue(machine.record['cleanup_verified'])
        for endpoint in probe.endpoints:
            self.assertIsNotNone(endpoint.process.poll())
            self.assertFalse(endpoint.path.exists())

    def test_sigterm_cleans_both_guests_and_endpoints(self):
        class InterruptProbe(VsockTests):
            def interrupt_active_guests(self):
                self.allowed(self.a)
                self.allowed(self.b)
                os.kill(os.getpid(), signal.SIGTERM)
                self.fail('SIGTERM was not propagated')

        probe = InterruptProbe('interrupt_active_guests')
        result = unittest.TestResult()
        with self.assertRaises(launch.HarnessInterrupted) as caught, launch.handle_interrupts():
            probe.run(result)
        self.assert_clean_probe(probe, caught.exception, result)

    def test_first_sigterm_during_nested_machine_cleanup(self):
        class InterruptProbe(VsockTests):
            def interrupt_during_cleanup(self):
                self.allowed(self.a)
                self.allowed(self.b)
                log = self.b[0].log

                class SignalOnClose:
                    def close(self):
                        log.close()
                        os.kill(os.getpid(), signal.SIGTERM)

                self.b[0].log = SignalOnClose()

        probe = InterruptProbe('interrupt_during_cleanup')
        result = unittest.TestResult()
        with self.assertRaises(launch.HarnessInterrupted) as caught, launch.handle_interrupts():
            probe.run(result)
        self.assert_clean_probe(probe, caught.exception, result)


def notice(title, value):
    message = json.dumps(value).replace('%', '%25').replace('\r', '%0D').replace('\n', '%0A')
    print(f'::notice title={title}::' + message)


def main():
    launch.OUTPUT.mkdir(parents=True, exist_ok=True)
    report_path = launch.OUTPUT / 'issue011-report.json'
    report_path.unlink(missing_ok=True)
    launch.prerequisites()
    hashes, guest_build = launch.verify_assets(), verify()
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(case)
                               for case in (VsockTests, CancellationTests))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    report = dict(commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=launch.ROOT, text=True).strip(),
                  timestamp=datetime.now(timezone.utc).isoformat(),
                  kernel=platform.release(), asset_sha256=hashes, guest_build=guest_build,
                  machines_run=len(launch.RECORDS),
                  machines_booted=sum(r['boot_observed'] for r in launch.RECORDS),
                  machines_cleaned=sum(r['cleanup_verified'] for r in launch.RECORDS),
                  tests_run=result.testsRun, failures=len(result.failures), errors=len(result.errors),
                  skipped=len(result.skipped), scenarios=OBSERVATIONS, machines=launch.RECORDS,
                  diagnostics=[text for _, text in result.failures + result.errors],
                  scope='AF_VSOCK userspace probes and host endpoint binding; not malicious-kernel containment')
    report_path.write_text(json.dumps(report, indent=2) + '\n')
    notice('Vsock experiment evidence', {key: value for key, value in report.items()
                                       if key not in ('scenarios', 'machines', 'diagnostics', 'guest_build')})
    notice('Vsock guest build', guest_build)
    for record in OBSERVATIONS:
        notice('Vsock scenario ' + record['scenario'], record)
    for index, diagnostic in enumerate(report['diagnostics']):
        notice(f'Vsock failure {index}', diagnostic[-1800:])
    return 0 if (result.wasSuccessful() and result.testsRun == 6 and not result.skipped
                 and len(OBSERVATIONS) == 6 and all(not r['cleanup_errors'] for r in OBSERVATIONS)
                 and report['machines_run'] == report['machines_booted'] == report['machines_cleaned'] == 13) else 1


if __name__ == '__main__':
    try:
        with launch.handle_interrupts():
            sys.exit(main())
    except launch.HarnessInterrupted as error:
        print(f'VSOCK EXPERIMENT INTERRUPTED: {error!r}', file=sys.stderr)
        sys.exit(128 + error.args[0])
    except (OSError, RuntimeError) as error:
        print(f'VSOCK EXPERIMENT FAILED: {error!r}', file=sys.stderr)
        sys.exit(1)
