"""Offline checks of the issue-018 containment harness; no KVM required."""

import base64
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tests/kvm'))
sys.path.insert(0, str(ROOT / 'scripts/kvm'))

import issue_018 as containment


class StagingTests(unittest.TestCase):
    def test_staging_bodies_are_bounded_and_reassemble_exactly(self):
        data = bytes(range(256)) * 6 + b'tail'
        bodies = containment.staging_bodies('/scratch/l', data)
        self.assertEqual(bodies[0], b'unlink("/scratch/l");')
        self.assertEqual(bodies[-1], b'echo md5_file("/scratch/l");')
        for body in bodies:
            self.assertLessEqual(len(body), containment.MAX_BODY)
        chunks = [body.split(b'base64_decode("', 1)[1].split(b'")', 1)[0]
                  for body in bodies[1:-1]]
        for chunk in chunks:
            self.assertEqual(len(chunk) % 4, 0)
        self.assertEqual(base64.b64decode(b''.join(chunks)), data)

    def test_real_library_stays_within_the_exploit_bound(self):
        bodies = containment.staging_bodies('/scratch/l', containment.LIBRARY.encode())
        for body in bodies:
            self.assertLessEqual(len(body), containment.MAX_BODY)


class LibraryTests(unittest.TestCase):
    def test_library_uses_only_shell_free_primitives(self):
        source = containment.LIBRARY
        self.assertTrue(source.startswith('<?php'))
        for forbidden in ('shell_exec', 'system(', 'passthru', 'exec(', '`'):
            self.assertNotIn(forbidden, source)
        # The guest has no /bin/sh; proc_open must use the array form.
        self.assertIn('proc_open(array_merge', source)
        self.assertIn('proc_open(["/init"', source)
        self.assertIn('proc_open(["/bin/guest-bridge"', source)

    def test_library_defines_every_probe_primitive(self):
        for name in ('tcp', 'udo', 'rw', 'icmp', 'bb', 'vs', 'op', 'ctl', 'rdx', 'envs'):
            self.assertIn(f'function {name}(', containment.LIBRARY)


class ClassifierTests(unittest.TestCase):
    """The denial classifier must never let a success or an empty reply pass,
    because busybox tools print nothing on some successes (review finding)."""

    def make(self):
        class Fake(containment.ContainmentTests):
            def __init__(self):
                self.failures = []

            def fail(self, message):
                raise AssertionError(message)

        return Fake()

    def test_success_prefixes_and_empty_replies_never_classify_as_denied(self):
        checker = self.make()
        # A successful busybox ping and a silent successful remount/touch.
        for reply, tokens in [
            (b'PING 169.254.169.254 (169.254.169.254): 56 data bytes\n64 bytes from x', [b'unreachable']),
            (b'', [b'Permission denied', b'Read-only']),
            (b'ok', [b'errno:']),
            (b'sent', [b'errno:']),
            (b'resolved:169.254.169.254', [b'errno:']),
            (b'errno:101', [b'Read-only file system']),
        ]:
            with self.subTest(reply=reply):
                with self.assertRaises(AssertionError):
                    checker.fail_unless_denied(reply, tokens)

    def test_known_failure_tokens_do_classify_as_denied(self):
        checker = self.make()
        for reply, tokens in [
            (b'errno:101', [b'errno:']),
            (b'errno:104', [b'errno:', b'timeout']),
            (b'timeout', [b'errno:', b'timeout']),
            (b'mount: mounting /dev/root on / failed: Permission denied',
             [b'Permission denied', b'Read-only', b'failed']),
            (b'touch: /scratch/../x: Read-only file system', [b'Read-only file system']),
            (b'ping: sendto: Network is unreachable', [b'unreachable']),
        ]:
            with self.subTest(reply=reply):
                checker.fail_unless_denied(reply, tokens)

    def test_unavailable_primitives_fail_loudly(self):
        checker = self.make()
        for reply in (b'na', b'nostage', b'sh: applet not found'):
            with self.subTest(reply=reply):
                with self.assertRaises(AssertionError):
                    checker.fail_unless_denied(reply, [b'errno:'])


class ProbeTests(unittest.TestCase):
    def test_probe_redacts_the_canary(self):
        before = len(containment.PROBES)
        leak = containment.CANARY.encode()
        containment.probe('alpha', 'leaky', 'host_surface', leak, 'observed')
        record = containment.PROBES.pop()
        self.assertNotIn(containment.CANARY, record['result'])
        self.assertEqual(len(containment.PROBES), before)

    def test_summary_is_annotation_free_and_json_serialisable(self):
        import json
        report = dict(commit='c', tests_run=3, failures=0, errors=0, skipped=0, scope='s',
                      rce_build=dict(php_sha256='p', outputs={'rce-root.ext4': 'r'}),
                      probes=[dict(kind='control', name='permitted_operation', verdict='Y', result='Y'),
                              dict(kind='egress', name='tcp:metadata:80', verdict='denied', result='errno:101')],
                      traps_total=[0, 0, 0])
        summary = containment.summarize(report, True, True)
        self.assertEqual(summary['permitted_operations'], 1)
        self.assertTrue(summary['canary_absent'])
        lines = []
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / 'step-summary.md'
            containment.emit_summary(summary, environ={'GITHUB_STEP_SUMMARY': str(target)}, out=lines.append)
            self.assertIn('permitted_operations', target.read_text())
        containment.emit_summary(summary, environ={}, out=lines.append)
        # Issues 010-016 already use GitHub's 50-annotation job budget.
        self.assertEqual(len(lines), 2)
        self.assertFalse(any('::notice' in line or '::error' in line or '::warning' in line
                             for line in lines))
        json.dumps(summary)
        self.assertNotIn('transport.notice', (ROOT / 'tests/kvm/issue_018.py').read_text())


if __name__ == '__main__':
    unittest.main()