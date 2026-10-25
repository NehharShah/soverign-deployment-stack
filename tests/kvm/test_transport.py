"""Host transport helper checks, separate from real guest evidence."""

import json
import os
import signal
from pathlib import Path
import socket
import struct
import tempfile
import threading
import time
import unittest

from transport import Endpoint, receive_frame, send_frame
import issue_011
import issue_010 as launch


class TransportTests(unittest.TestCase):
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
                self.assertFalse(probe.endpoint.thread.is_alive())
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

    def test_frame_rejects_size_before_reading_body(self):
        reader, writer = socket.socketpair()
        with reader, writer:
            writer.sendall(struct.pack('!I', 1025))
            with self.assertRaises(ValueError):
                receive_frame(reader)

    def test_incomplete_frame_has_a_total_deadline(self):
        reader, writer = socket.socketpair()
        with reader, writer:
            writer.sendall(b'\0')
            started = time.monotonic()
            with self.assertRaises(TimeoutError):
                receive_frame(reader, timeout=0.05)
            self.assertLess(time.monotonic() - started, 0.5)

    def test_valid_frame_preserves_exact_bytes(self):
        reader, writer = socket.socketpair()
        with reader, writer:
            send_frame(writer, b'hello\x00world')
            self.assertEqual(receive_frame(reader), b'hello\x00world')

    def test_trickling_bytes_does_not_reset_frame_deadline(self):
        reader, writer = socket.socketpair()
        stop = threading.Event()
        def trickle():
            while not stop.wait(0.015):
                try:
                    writer.sendall(b'x')
                except OSError:
                    return
        with reader, writer:
            writer.sendall(struct.pack('!I', 1000))
            worker = threading.Thread(target=trickle)
            worker.start()
            try:
                started = time.monotonic()
                with self.assertRaises(TimeoutError):
                    receive_frame(reader, timeout=0.1)
                self.assertLess(time.monotonic() - started, 0.5)
            finally:
                stop.set()
                worker.join(timeout=1)
            self.assertFalse(worker.is_alive())

    def test_cleanup_rejects_replacement_even_if_symlink_target_is_missing(self):
        with tempfile.TemporaryDirectory() as directory:
            endpoint = Endpoint(Path(directory) / 'v.sock_7001', 'alpha', 3, os.getpid(), os.getuid())
            endpoint.start()
            endpoint.path.unlink()
            endpoint.path.symlink_to(Path(directory) / 'missing')
            with self.assertRaisesRegex(RuntimeError, 'was replaced'):
                endpoint.close()
            self.assertTrue(endpoint.path.is_symlink())
            self.assertFalse(endpoint.thread.is_alive())

    def test_endpoint_identity_is_not_taken_from_payload(self):
        with tempfile.TemporaryDirectory() as directory:
            endpoint = Endpoint(Path(directory) / 'v.sock_7001', 'alpha', 3,
                                os.getpid(), os.getuid())
            endpoint.start()
            try:
                for claim in [dict(principal='beta', cid=3, message='x'),
                              dict(principal='alpha', cid=4, message='x'),
                              dict(principal='alpha', cid=True, message='x'),
                              dict(principal='alpha', cid=3, message='x', endpoint='/other')]:
                    with socket.socket(socket.AF_UNIX) as client:
                        client.connect(str(endpoint.path))
                        send_frame(client, json.dumps(claim).encode())
                        self.assertEqual(receive_frame(client), b'DENIED')
                with socket.socket(socket.AF_UNIX) as client:
                    client.connect(str(endpoint.path))
                    send_frame(client, b'{"principal":"alpha","cid":3,"message":"ok"}')
                    response = json.loads(receive_frame(client))
                    self.assertEqual(response, dict(instance='alpha', generation=endpoint.generation, message='ok'))
            finally:
                endpoint.close()
            self.assertFalse(endpoint.path.exists())

    def test_duplicate_keys_and_invalid_json_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            endpoint = Endpoint(Path(directory) / 'v.sock_7001', 'alpha', 3, os.getpid(), os.getuid())
            endpoint.start()
            try:
                for payload in [b'{"principal":"beta","principal":"alpha","cid":3,"message":"x"}',
                                b'{"principal":"alpha","cid":NaN,"message":"x"}',
                                b'{"principal":"alpha","cid":3,"message":"\\ud800"}', b'not json']:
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
                send_frame(client, b'{"principal":"alpha","cid":3,"message":"ok"}')
                self.assertNotEqual(receive_frame(client), b'DENIED')
                endpoint.close()
                self.assertEqual(client.recv(1), b'')
            self.assertFalse(endpoint.thread.is_alive())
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
