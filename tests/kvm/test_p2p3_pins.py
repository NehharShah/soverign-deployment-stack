"""Offline checks of the issue-212 P2/P3 pins and lane structure; no KVM."""

import json
import struct
import sys
import unittest
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/kvm'))

from import_p3_redis import require_x86_64_elf, LIBC_MEMBERS  # noqa: E402
import build_p2_httpd  # noqa: E402
import import_p3_redis  # noqa: E402

ARTIFACTS = ROOT / 'tests/kvm/artifacts.json'


def elf(machine=0x3E, ident=b'\x7fELF\x02\x01'):
    header = bytearray(64)
    header[:len(ident)] = ident
    struct.pack_into('<H', header, 18, machine)
    struct.pack_into('<Q', header, 32, 64)
    struct.pack_into('<H', header, 16, 2)  # ET_EXEC
    return bytes(header)


P2_PINS = ('httpd-2.4.49', 'httpd-2.4.51', 'apr-1.7.0', 'apr-util-1.6.1',
           'pcre-8.45')
P3_PINS = ('redis-server-5.0.7-2', 'redis-tools-5.0.7-2', 'liblua5.1-0',
           'libc6-2.29-2',
           'redis-server-5.0.14-1+deb10u2', 'redis-tools-5.0.14-1+deb10u2')


def pins(keys):
    all_pins = json.loads(ARTIFACTS.read_text())
    return {key: all_pins[key] for key in keys}


class P2PatchControlTests(unittest.TestCase):
    """The F1 regression test: 2.4.50 as a control is still-vulnerable."""

    def test_p2_negative_control_is_251_and_250_is_absent(self):
        sel = pins(['httpd-2.4.49', 'httpd-2.4.51'])
        self.assertEqual(sel['httpd-2.4.51']['version'].split('-')[0], '2.4.51')
        self.assertNotIn('httpd-2.4.50', ARTIFACTS.read_text())
        self.assertIn('2.4.50', sel['httpd-2.4.51']['comment'])

    def test_p2_dependency_is_pcre1_not_pcre2(self):
        # The 2026-12-15 dispatch root cause: httpd 2.4.49/2.4.51 predate
        # PCRE2, so a pcre2-config --with-pcre value can never configure the
        # build. The lane dep pin MUST be PCRE1 pcre-8.45 and the pin table
        # must not carry a pcre2 artifact.
        self.assertIn('pcre-8.45', pins(['pcre-8.45']))
        self.assertNotIn('pcre2', ' '.join(build_p2_httpd.DEP_PINS))
        self.assertEqual(build_p2_httpd.DEP_PINS['pcre'], 'pcre-8.45')
        self.assertTrue(ARTIFACTS.read_text().count('"pcre2') == 0,
                        'a pcre2 artifact pin remains in artifacts.json')

    def test_p2_lane_passes_pcre_config_not_pcre2_config(self):
        source = (ROOT / 'scripts/kvm/build_p2_httpd.py').read_text()
        self.assertIn("'--with-pcre=' + str(install_root / 'bin' / 'pcre-config')",
                      source)
        self.assertNotIn('pcre2-config', source)


class P3ControlTests(unittest.TestCase):
    def test_p3_control_names_the_dsa_fixed_version(self):
        sel = pins(['redis-server-5.0.14-1+deb10u2', 'liblua5.1-0'])
        self.assertIn('5.0.14-1+deb10u2',
                      sel['redis-server-5.0.14-1+deb10u2']['version'])
        self.assertIn('DSA-5081-1', sel['redis-server-5.0.14-1+deb10u2']['comment'])
        self.assertIn('5:5.0.7-2',
                      json.loads(ARTIFACTS.read_text())['redis-server-5.0.7-2']['version'])

    def test_liblua_pin_is_period_correct_buster_build(self):
        sel = pins(['liblua5.1-0'])
        self.assertIn('5.1.5-8.1+b3', sel['liblua5.1-0']['version'])

    def test_p3_libc6_closure_pin_is_glibc_229(self):
        # The 2026-12-15 dispatch finding: only liblua was staged, so the
        # daemons died status 1 in the minimal musl guest. The 2026-12-17
        # run refined it: the vulnerable redis-tools 5.0.7-2 ELF requires
        # the GLIBC_2.29-versioned libm `log` symbol, so the closure pin is
        # glibc 2.29-2 (the DSA control needs only <=2.28). The pinned deb
        # must carry the FULL closure members the import lane extracts.
        sel = pins(['libc6-2.29-2'])
        self.assertIn('2.29-2', sel['libc6-2.29-2']['version'])
        self.assertIn('GLIBC_2.29', sel['libc6-2.29-2']['comment'])
        self.assertNotIn('2.28-10', sel['libc6-2.29-2']['url'])
        self.assertEqual(len(LIBC_MEMBERS), 7)
        staged_names = {staged for _, staged in LIBC_MEMBERS}
        self.assertLessEqual(
            {'ld-linux-x86-64.so.2', 'libc.so.6', 'libm.so.6', 'librt.so.1',
             'libpthread.so.0', 'libdl.so.2', 'libcrypt.so.1'}, staged_names)
        extras = sorted(staged for _, _, staged in import_p3_redis.EXTRA_PINS)
        self.assertEqual(extras, ['libatomic.so.1', 'libgcc_s.so.1',
                                  'libhiredis.so.0.14', 'libjemalloc.so.2',
                                  'liblua5.1-bitop.so.0', 'liblua5.1-cjson.so.0',
                                  'libstdc++.so.6'])
        all_pins = json.loads(ARTIFACTS.read_text())
        for pin_key, _, _ in import_p3_redis.EXTRA_PINS:
            self.assertIn(pin_key, all_pins)
        source = (ROOT / 'scripts/kvm/import_p3_redis.py').read_text()
        for member_path, _ in LIBC_MEMBERS:
            self.assertIn(member_path, source)

    def test_p3_runner_demons_go_through_the_staged_loader(self):
        source = (ROOT / 'tests/kvm/issue_212.py').read_text()
        self.assertIn('daemon-on /lib/ld-linux-x86-64.so.2 /bin/httpd', source)
        self.assertIn('daemon-on /lib/ld-linux-x86-64.so.2 /bin/redis-server',
                      source)
        self.assertIn('library_paths', source)


class P3ElfChecks(unittest.TestCase):
    def test_accepts_valid_x86_64_elf(self):
        require_x86_64_elf(elf())

    def test_rejects_wrong_architecture(self):
        with self.assertRaisesRegex(RuntimeError, 'not x86-64'):
            require_x86_64_elf(elf(machine=0xB7))

    def test_rejects_truncation_and_non_elf(self):
        with self.assertRaisesRegex(RuntimeError, 'not a valid ELF'):
            require_x86_64_elf(b'\x00' + b'x' * 63)
        with self.assertRaisesRegex(RuntimeError, 'not a little-endian'):
            require_x86_64_elf(elf(ident=b'\x7fELF\x01\x01'))


class P5PinChecks(unittest.TestCase):
    """Issue #213 P5 (Shellshock) pin shape: https sources, 64-hex digests,
    exactly the two control legs (no incomplete-fix 4.x variant)."""

    def test_p5_pin_shape(self):
        all_pins = json.loads(ARTIFACTS.read_text())
        from build_p5_bash import PIN_KEYS
        for key in PIN_KEYS:
            pin = all_pins[key]
            self.assertEqual(set(pin) - set('url sha256 version comment'.split()),
                             set(), key)
            self.assertTrue(pin['url'].startswith('https://'), key)
            self.assertEqual(len(pin['sha256']), 64, key)
            self.assertTrue(set(pin['sha256']) <= set('0123456789abcdef'), key)
            self.assertIn('issue #213', pin['comment'], key)
        self.assertEqual(set(PIN_KEYS), {'bash-4.3-base', 'bash-5.1.16'},
                         'the control is the fully fixed bash-5.1.16 only')

    def test_p5_control_refuses_the_incomplete_fix_train(self):
        all_pins = json.loads(ARTIFACTS.read_text())
        for forbidden in ('bash-4.3.30', 'bash-4.4', 'bash-4.5', 'bash-4.3-patch-levels'):
            self.assertNotIn(forbidden, all_pins,
                             'an incomplete CVE-2014-7169/7186-fix bash '
                             'must never be a negative control')
