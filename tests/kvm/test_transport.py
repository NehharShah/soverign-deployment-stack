"""Host transport helper checks, separate from real guest evidence."""

import json
import os
import signal
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch

from host_endpoint import Endpoint
from probe_io import receive_frame, send_frame
import issue_011
import issue_010 as launch
import host_endpoint


class TransportTests(unittest.TestCase):
    def test_signal_between_spawn_and_assignment_does_not_orphan_rust_process(self):
        for signum in [signal.SIGINT, signal.SIGTERM]:
            with self.subTest(signal=signum), tempfile.TemporaryDirectory() as directory:
                endpoint = Endpoint(Path(directory) / 'v.sock_7001', 'alpha', 3, os.getpid(), os.getuid())
                original = host_endpoint.subprocess.Popen
                children = []
                def spawn_and_signal(*args, **kwargs):
                    child = original(*args, **kwargs)
                    children.append(child)
                    os.kill(os.getpid(), signum)
                    return child
                try:
                    with patch('host_endpoint.subprocess.Popen', side_effect=spawn_and_signal), launch.handle_interrupts():
                        with self.assertRaises(launch.HarnessInterrupted) as raised:
                            endpoint.start()
                    self.assertEqual(raised.exception.args, (signum,))
                    self.assertIsNone(raised.exception.__cause__)
                    self.assertEqual(endpoint.process.returncode, 0)
                    self.assertFalse(endpoint.path.exists())
                finally:
                    for child in children:
                        if child.poll() is None:
                            child.kill()
                            child.wait(timeout=5)

    def test_startup_cancellation_preserves_cleanup_error_as_cause(self):
        with tempfile.TemporaryDirectory() as directory:
            endpoint = Endpoint(Path(directory) / 'v.sock_7001', 'alpha', 3, os.getpid(), os.getuid())
            with patch('host_endpoint.subprocess.Popen', side_effect=launch.HarnessInterrupted(15)), \
                 patch.object(endpoint, 'close', side_effect=RuntimeError('injected cleanup error')):
                with self.assertRaises(launch.HarnessInterrupted) as raised:
                    endpoint.start()
            self.assertIn('injected cleanup error', str(raised.exception.__cause__))

    def test_nested_cleanup_signal_does_not_abandon_remaining_resources(self):
        closed = []
        class OrdinaryResource:
            def close(self):
                closed.append('ordinary')

        class NestedResource:
            def close(self):
                with launch.defer_interrupts():
                    os.kill(os.getpid(), signal.SIGTERM)
                    closed.append('nested')

        class InterruptedProbe(issue_011.VsockTests):
            def setUp(self):
                self.addCleanup(self.cleanup)
                self.own(OrdinaryResource())
                self.own(NestedResource())

            def operation(self):
                pass

        probe = InterruptedProbe('operation')
        with self.assertRaises(launch.HarnessInterrupted), launch.handle_interrupts():
            probe.run(unittest.TestResult())
        self.assertEqual(closed, ['nested', 'ordinary'])
        self.assertEqual(probe.resources, [])

    def test_interrupt_during_setup_or_operation_still_cleans_endpoint(self):
        for phase in ['setup', 'operation']:
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as directory:
                class InterruptedProbe(issue_011.VsockTests):
                    def setUp(self):
                        self.addCleanup(self.cleanup)
                        self.endpoint = self.own(Endpoint(Path(directory) / 'v.sock_7001', 'alpha', 3,
                                                         os.getpid(), os.getuid()))
                        self.endpoint.start()
                        if phase == 'setup':
                            raise launch.HarnessInterrupted(15)

                    def operation(self):
                        raise launch.HarnessInterrupted(15)

                probe = InterruptedProbe('operation')
                with self.assertRaises(launch.HarnessInterrupted):
                    probe.run(unittest.TestResult())
                self.assertEqual(probe.resources, [])
                self.assertIsNotNone(probe.endpoint.process.poll())
                self.assertFalse(probe.endpoint.path.exists())

    def test_interrupt_is_preserved_when_resource_cleanup_also_fails(self):
        class BrokenResource:
            def close(self):
                raise RuntimeError('injected cleanup failure')

        class InterruptedProbe(issue_011.VsockTests):
            def setUp(self):
                self.own(BrokenResource())
                raise launch.HarnessInterrupted(15)

            def operation(self):
                pass

        with self.assertRaises(launch.HarnessInterrupted) as raised:
            InterruptedProbe('operation').run(unittest.TestResult())
        self.assertIsInstance(raised.exception.__cause__, RuntimeError)
        self.assertIn('injected cleanup failure', str(raised.exception.__cause__))

    def test_cleanup_rejects_replacement_even_if_symlink_target_is_missing(self):
        with tempfile.TemporaryDirectory() as directory:
            endpoint = Endpoint(Path(directory) / 'v.sock_7001', 'alpha', 3, os.getpid(), os.getuid())
            endpoint.start()
            endpoint.path.unlink()
            endpoint.path.symlink_to(Path(directory) / 'missing')
            with self.assertRaisesRegex(RuntimeError, 'was replaced'):
                endpoint.close()
            self.assertTrue(endpoint.path.is_symlink())
            self.assertIsNotNone(endpoint.process.poll())

    def test_endpoint_identity_is_not_taken_from_payload(self):
        with tempfile.TemporaryDirectory() as directory:
            endpoint = Endpoint(Path(directory) / 'v.sock_7001', 'alpha', 3,
                                os.getpid(), os.getuid())
            endpoint.start()
            try:
                for claim in [dict(version=1, principal='beta', cid=3, message='x'),
                              dict(version=1, principal='alpha', cid=4, message='x'),
                              dict(version=1, principal='alpha', cid=True, message='x'),
                              dict(version=1, principal='alpha', cid=3, message='x', endpoint='/other')]:
                    with socket.socket(socket.AF_UNIX) as client:
                        client.connect(str(endpoint.path))
                        send_frame(client, json.dumps(claim).encode())
                        self.assertEqual(receive_frame(client), b'DENIED')
                with socket.socket(socket.AF_UNIX) as client:
                    client.connect(str(endpoint.path))
                    send_frame(client, b'{"version":1,"principal":"alpha","cid":3,"message":"ok"}')
                    response = json.loads(receive_frame(client))
                    self.assertEqual(response, dict(version=1, instance='alpha', generation=endpoint.generation, message='ok'))
            finally:
                endpoint.close()
            self.assertFalse(endpoint.path.exists())

    def test_duplicate_keys_and_invalid_json_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            endpoint = Endpoint(Path(directory) / 'v.sock_7001', 'alpha', 3, os.getpid(), os.getuid())
            endpoint.start()
            try:
                for payload in [b'{"version":1,"principal":"beta","principal":"alpha","cid":3,"message":"x"}',
                                b'{"version":1,"principal":"alpha","cid":NaN,"message":"x"}',
                                b'{"version":1,"principal":"alpha","cid":3,"message":"\\ud800"}', b'not json']:
                    with socket.socket(socket.AF_UNIX) as client:
                        client.connect(str(endpoint.path))
                        send_frame(client, payload)
                        self.assertEqual(receive_frame(client), b'DENIED')
            finally:
                endpoint.close()

    def test_revocation_closes_existing_connection_and_removes_path(self):
        with tempfile.TemporaryDirectory() as directory:
            endpoint = Endpoint(Path(directory) / 'v.sock_7001', 'alpha', 3, os.getpid(), os.getuid())
            endpoint.start()
            with socket.socket(socket.AF_UNIX) as client:
                client.settimeout(2)
                client.connect(str(endpoint.path))
                send_frame(client, b'{"version":1,"principal":"alpha","cid":3,"message":"ok"}')
                self.assertNotEqual(receive_frame(client), b'DENIED')
                endpoint.close()
                self.assertEqual(client.recv(1), b'')
            self.assertIsNotNone(endpoint.process.poll())
            self.assertFalse(endpoint.path.exists())

    def test_unexpected_peer_pid_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            endpoint = Endpoint(Path(directory) / 'v.sock_7001', 'alpha', 3, os.getppid(), os.getuid())
            endpoint.start()
            try:
                with socket.socket(socket.AF_UNIX) as client:
                    client.connect(str(endpoint.path))
                    self.assertEqual(receive_frame(client), b'DENIED')
            finally:
                endpoint.close()


if __name__ == '__main__':
    unittest.main()
