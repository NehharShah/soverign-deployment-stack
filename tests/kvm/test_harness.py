"""Hardware-independent negative checks; these do not count as guest execution."""

import hashlib
import importlib.util
from pathlib import Path
import socket
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ROOT = Path(__file__).resolve().parents[2]
harness = load("issue_010", ROOT / "tests/kvm/issue_010.py")
prepare = load("prepare", ROOT / "scripts/kvm/prepare.py")
sandbox_launch = load("sandbox_launch", ROOT / "scripts/kvm/sandbox_launch.py")


class HarnessTests(unittest.TestCase):

    def test_sandbox_helper_builds_a_deterministic_initramfs_with_name_data_extras(self):
        # Regression (KVM dispatch 52698696114): the #355 helper passed
        # (name, mode, data, uid, gid) tuples where prepare.initramfs
        # unpacks (name, data) — every build failed, masked by the
        # helper's blanket "initramfs build failed" refusal.
        scripts_root = str(ROOT / "scripts" / "kvm")
        if scripts_root not in sys.path:
            sys.path.insert(0, scripts_root)
        self.assertRaises(ValueError, prepare.initramfs, b"busybox", b"init",
                          extras=[("snippet.sh", 0o644, b"data", 0, 0)])
        archive = prepare.initramfs(
            b"busybox-bytes", sandbox_launch.generate_init(),
            extras=[("snippet.sh", b"echo hi\n")])
        self.assertIn(b"snippet.sh", archive)
        self.assertIn(b"echo hi\n", archive)
        with tempfile.TemporaryDirectory() as work:
            snippet = Path(work) / "snippet"
            snippet.write_bytes(b"echo hi\n")
            with mock.patch.object(sandbox_launch, "load_busybox",
                                   lambda: b"busybox-bytes"):
                image_path, digest = sandbox_launch.build_initramfs(work, snippet)
            self.assertEqual(len(digest), 64)
            written = Path(image_path).read_bytes()
            self.assertEqual(written, archive)
            self.assertEqual(hashlib.sha256(written).hexdigest(), digest)
            self.assertEqual(oct(Path(image_path).stat().st_mode & 0o777), oct(0o600))

    def test_sandbox_helper_readiness_marker_survives_serial_onlcr(self):
        # Regression (KVM dispatch 52719309046): the guest's serial tty rewrites
        # LF to CRLF (ONLCR), so a newline-terminated readiness marker never
        # matches in the console stream (the #10 harness matches the bare marker).
        self.assertNotIn(b"\n", sandbox_launch.READY_MARKER)
        self.assertNotIn(b"\r", sandbox_launch.READY_MARKER)
        with tempfile.TemporaryDirectory() as directory:
            console = Path(directory) / "console.log"
            console.write_bytes(b"[ 0.49] kernel line\r\n"
                                b"SOVEREIGN_SANDBOX_READY\r\n")
            self.assertTrue(sandbox_launch.wait_for_marker(
                console, sandbox_launch.READY_MARKER, timeout=1))
            console.write_bytes(b"[ 0.49] kernel line\r\n")
            self.assertFalse(sandbox_launch.wait_for_marker(
                console, sandbox_launch.READY_MARKER, timeout=0.1))

    def test_cancellation_survives_a_simultaneous_cleanup_failure(self):
        with self.assertRaises(harness.HarnessInterrupted) as caught, harness.handle_interrupts():
            with harness.defer_interrupts():
                signal.raise_signal(signal.SIGTERM)
                raise RuntimeError("controlled cleanup failure")
        self.assertIsInstance(caught.exception.__context__, RuntimeError)
        self.assertEqual(str(caught.exception.__context__), "controlled cleanup failure")

    def test_first_signal_during_cleanup_is_deferred_until_jail_is_removed(self):
        for number in [signal.SIGTERM, signal.SIGINT]:
            machine = harness.Machine("cleanup-signal-helper")
            machine.process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])

            class SignalOnClose:
                def close(self):
                    signal.raise_signal(number)

            machine.log = SignalOnClose()
            with self.assertRaises(harness.HarnessInterrupted), harness.handle_interrupts():
                machine.close()
            self.assertEqual(machine.process.poll(), -signal.SIGTERM)
            self.assertFalse(machine.base.exists())
            self.assertTrue(machine.record["cleanup_verified"])

    def test_premature_process_exit_cannot_count_as_successful_stop(self):
        machine = harness.Machine("premature-exit-helper")
        machine.process = subprocess.Popen([sys.executable, "-c", "raise SystemExit(23)"])
        machine.process.wait(timeout=5)
        with self.assertRaisesRegex(RuntimeError, "exited before requested stop"):
            machine.close()
        self.assertFalse(machine.record["cleanup_verified"])
        self.assertFalse(machine.base.exists())

    def test_sigterm_and_sigint_run_finally_and_restore_handlers(self):
        for number in [signal.SIGTERM, signal.SIGINT]:
            previous = signal.getsignal(number)
            cleaned = []
            with self.assertRaises(harness.HarnessInterrupted), harness.handle_interrupts():
                try:
                    signal.raise_signal(number)
                finally:
                    cleaned.append(True)
            self.assertEqual(cleaned, [True])
            self.assertEqual(signal.getsignal(number), previous)

    def test_missing_kvm_is_a_failure_not_a_skip(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(RuntimeError, "KVM|kvm"):
                harness.prerequisites(Path(directory) / "missing-kvm")

    def test_non_device_kvm_path_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fake-kvm"
            path.touch()
            with self.assertRaisesRegex(RuntimeError, "character device"):
                harness.prerequisites(path)

    def test_missing_and_non_executable_jailer_fail_before_launch(self):
        with tempfile.TemporaryDirectory() as directory:
            jailer = Path(directory) / "jailer"
            for exists in [False, True]:
                if exists:
                    jailer.write_text("not executable")
                    jailer.chmod(0o600)
                with self.assertRaisesRegex(RuntimeError, "Jailer is missing or inaccessible"):
                    harness.prerequisites(Path("/dev/null"), jailer)

    def test_live_process_is_detected_and_test_cleans_it_up(self):
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "absent"
            process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
            try:
                with self.assertRaisesRegex(RuntimeError, "Leaked VMM"):
                    harness.assert_clean(process, missing, missing, missing)
            finally:
                process.terminate()
                process.wait(timeout=5)
            harness.assert_clean(process, missing, missing, missing)

    def test_leaked_unix_socket_is_detected(self):
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "absent"
            path = Path(directory) / "api.socket"
            with socket.socket(socket.AF_UNIX) as sock:
                sock.bind(str(path))
                with self.assertRaisesRegex(RuntimeError, "Leaked API socket"):
                    harness.assert_clean(None, path, missing, missing)
            path.unlink()
            harness.assert_clean(None, path, missing, missing)

    def test_leaked_cgroup_and_jail_paths_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            existing = Path(directory)
            missing = existing / "absent"
            with self.assertRaisesRegex(RuntimeError, "Leaked cgroup"):
                harness.assert_clean(None, missing, existing, missing)
            with self.assertRaisesRegex(RuntimeError, "Leaked jail"):
                harness.assert_clean(None, missing, missing, existing)

    def test_corrupt_download_cache_fails_without_fetching(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "asset"
            path.write_bytes(b"corrupted")
            with self.assertRaisesRegex(RuntimeError, "checksum"):
                prepare.verified_download({"url": "https://invalid.example/unused", "sha256": "0" * 64}, path)
            self.assertEqual(path.read_bytes(), b"corrupted")

    def test_fixture_bytes_are_repeatable_and_changes_affect_digest(self):
        original = prepare.initramfs(b"busybox fixture", b"init fixture")
        self.assertEqual(original, prepare.initramfs(b"busybox fixture", b"init fixture"))
        self.assertNotEqual(original, prepare.initramfs(b"changed binary", b"init fixture"))
        self.assertNotEqual(original, prepare.initramfs(b"busybox fixture", b"changed init"))


if __name__ == "__main__":
    unittest.main()
