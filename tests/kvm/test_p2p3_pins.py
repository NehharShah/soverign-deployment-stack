"""Offline checks of the issue-212 P2/P3 pins and lane structure; no KVM."""

import json
import struct
import sys
import unittest
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/kvm'))

from import_p3_redis import require_x86_64_elf  # noqa: E402

ARTIFACTS = ROOT / 'tests/kvm/artifacts.json'


def elf(machine=0x3E, ident=b'\x7fELF\x02\x01'):
    header = bytearray(64)
    header[:len(ident)] = ident
    struct.pack_into('<H', header, 18, machine)
    struct.pack_into('<Q', header, 32, 64)
    struct.pack_into('<H', header, 16, 2)  # ET_EXEC
    return bytes(header)


P2_PINS = ('httpd-2.4.49', 'httpd-2.4.51', 'apr-1.7.0', 'apr-util-1.6.1')
P3_PINS = ('redis-server-5.0.7-2', 'redis-tools-5.0.7-2', 'liblua5.1-0',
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
