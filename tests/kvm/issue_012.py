#!/usr/bin/env python3
"""Real read-only-root and fresh-scratch tests; Rust owns image validation/probes."""

from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import unittest

import issue_010 as launch
from issue_011 import notice

sys.path.insert(0, str(launch.ROOT / 'scripts/kvm'))
from prepare_image import verify

OBSERVATIONS = []


def guest_result(console):
    """Only parse complete serial records; malformed completed records fail."""
    launch.require(b'SOVEREIGN_012_FAILURE' not in console,
                   'Guest image probe reported failure: ' + json.dumps(console[-1800:].decode(errors='replace')))
    lines = [line.removeprefix(b'SOVEREIGN_012_RESULT ') for line in console.splitlines(keepends=True)
             if line.startswith(b'SOVEREIGN_012_RESULT ') and line.endswith(b'\n')]
    if not lines:
        return None
    launch.require(len(lines) == 1, 'Duplicate guest image probe results')
    result = json.loads(lines[0])
    launch.require(isinstance(result, dict), 'Guest image probe result is not an object')
    return result


class ImageTests(unittest.TestCase):
    def test_controlled_rebuilds_match(self):
        report = verify()
        self.assertEqual(len(report['builds']), 2)
        self.assertEqual(report['builds'][0], report['builds'][1])
        self.assertEqual(report['root_sha256'][0], report['root_sha256'][1])

    def test_unexpected_secret_file_is_rejected(self):
        builder = launch.ROOT / 'target/debug/guest-image'
        init = launch.ROOT / 'target/x86_64-unknown-linux-musl/release/guest-image-probe'
        with tempfile.TemporaryDirectory(dir=launch.OUTPUT) as directory:
            tree = Path(directory) / 'tree'
            args = [str(launch.ASSETS / 'image-tools'), str(launch.ASSETS / 'image-busybox'), str(init), str(tree)]
            subprocess.run([str(builder), 'stage', *args], check=True, timeout=10)
            subprocess.run([str(builder), 'check-tree', *args], check=True, timeout=10)
            (tree / 'etc/credentials').write_text('synthetic fixture, never a real credential')
            result = subprocess.run([str(builder), 'check-tree', *args], capture_output=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b'unexpected', result.stderr)
            self.assertNotIn(b'synthetic fixture', result.stdout + result.stderr)

    def test_readonly_backing_and_fresh_scratch_after_replacement(self):
        instances = []
        for name in ['initial', 'replacement']:
            machine = launch.Machine('image-' + name, root_disk=launch.ASSETS / 'root.ext4', root_probe_alias=True)
            canary = machine.base / 'issue012-canary'
            canary.write_bytes(b'host-only-canary')
            try:
                machine.start()
                log = launch.OUTPUT / (machine.name + '.log')
                result = None
                def ready():
                    nonlocal result
                    launch.require(machine.process.poll() is None, 'VMM exited before image probe')
                    result = guest_result(log.read_bytes())
                    return result is not None
                launch.wait_for(ready, 'Guest image probe timeout', timeout=45)
                self.assertEqual(result['instance'], machine.identifier)
                self.assertTrue(result['scratch_fresh'] and result['scratch_write_read'] and result['remount_denied'])
                self.assertEqual(result['root_write_errno'], 30)
                self.assertIs(result['raw_read_ext4_magic'], True)
                self.assertEqual(result['raw_write_errno'], 1)
                self.assertIs(result['guest_clear_readonly_succeeded'], True)
                self.assertIs(result['effective_readonly_after_clear'], True)
                self.assertEqual(result['raw_probe_device'], '/dev/vdb')
                self.assertEqual(result['host_path_errno'], 2)
                self.assertEqual(canary.read_bytes(), b'host-only-canary')
                self.assertEqual((machine.jail / 'root.ext4').stat().st_mode & 0o777, 0o444)
                self.assertEqual((machine.jail / 'root.ext4').stat().st_uid, 0)
                instances.append(result['instance'])
                OBSERVATIONS.append(result)
            finally:
                machine.close()
            self.assertEqual(machine.record['root_sha256_before'], machine.record['root_sha256_after_stop'])
        self.assertEqual(len(set(instances)), 2)


def main():
    launch.OUTPUT.mkdir(parents=True, exist_ok=True)
    report_path = launch.OUTPUT / 'issue012-report.json'
    report_path.unlink(missing_ok=True)
    launch.prerequisites()
    assets, build = launch.verify_assets(), verify()
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(ImageTests))
    report = dict(commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=launch.ROOT, text=True).strip(),
                  timestamp=datetime.now(timezone.utc).isoformat(), kernel=platform.release(),
                  tests_run=result.testsRun, failures=len(result.failures), errors=len(result.errors), skipped=len(result.skipped),
                  asset_sha256=assets, build=build, observations=OBSERVATIONS, machines=launch.RECORDS,
                  diagnostics=[text for _, text in result.failures + result.errors],
                  scope='controlled rebuilds, readonly backing and fresh RAM scratch; not malicious-kernel containment')
    report_path.write_text(json.dumps(report, indent=2) + '\n')
    notice('Image experiment evidence', {k: v for k, v in report.items() if k not in ('build', 'machines', 'observations', 'diagnostics')})
    notice('Image controlled rebuilds', dict(root_sha256=build['root_sha256'], builds=build['builds'], rustc=build['rustc']))
    for index, observation in enumerate(OBSERVATIONS):
        notice(f'Image guest probe {index}', observation)
    for machine in launch.RECORDS:
        notice('Image machine ' + machine['scenario'], machine)
    for index, diagnostic in enumerate(report['diagnostics']):
        notice(f'Image failure {index}', diagnostic[-1800:])
    if report['diagnostics']:
        for log in sorted(launch.OUTPUT.glob('image-*.log')):
            notice('Image escaped console ' + log.name, log.read_bytes()[-2800:].decode(errors='replace'))
    complete = len(launch.RECORDS) == 2 and all(m['boot_observed'] and m['cleanup_verified'] for m in launch.RECORDS)
    return 0 if result.wasSuccessful() and result.testsRun == 3 and not result.skipped and complete else 1


if __name__ == '__main__':
    try:
        with launch.handle_interrupts():
            sys.exit(main())
    except launch.HarnessInterrupted as error:
        print(f'IMAGE EXPERIMENT INTERRUPTED: {error!r}', file=sys.stderr)
        sys.exit(128 + error.args[0])
    except (OSError, RuntimeError) as error:
        print(f'IMAGE EXPERIMENT FAILED: {error!r}', file=sys.stderr)
        sys.exit(1)
