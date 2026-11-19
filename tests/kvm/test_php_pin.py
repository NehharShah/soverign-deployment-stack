"""Offline checks of the issue-017 PHP interpreter pin and structural validation; no KVM."""

import json
from pathlib import Path
import re
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/kvm'))

from prepare_rce import PT_DYNAMIC, PT_INTERP, require_static_x86_64_elf


def elf(machine=0x3E, kinds=(1, 4), ident=b'\x7fELF\x02\x01'):
    """Minimal ELF64 header followed by program headers of the given types."""
    header = bytearray(64)
    header[:len(ident)] = ident
    struct.pack_into('<H', header, 18, machine)
    struct.pack_into('<Q', header, 32, 64)
    struct.pack_into('<HH', header, 54, 56, len(kinds))
    return bytes(header) + b''.join(struct.pack('<I', kind) + bytes(52) for kind in kinds)


class PhpPinTests(unittest.TestCase):
    def test_pin_is_concrete_https_and_names_the_archive_member(self):
        pin = json.loads((ROOT / 'tests/kvm/artifacts.json').read_text())['php']
        self.assertTrue(pin['url'].startswith('https://'))
        # An unversioned or rolling name would silently change the pinned bytes.
        self.assertRegex(pin['url'], r'php-\d+\.\d+\.\d+-cli-linux-x86_64\.tar\.gz$')
        for key in ('sha256', 'member_sha256'):
            self.assertRegex(pin[key], re.compile(r'^[0-9a-f]{64}$'))
        # tarfile member names are exact: './php' does not match 'php'.
        self.assertFalse(pin['member'].startswith('./'))

    def test_accepts_static_x86_64(self):
        require_static_x86_64_elf(elf())

    def test_rejects_dynamic_interpreter_or_dynamic_section(self):
        for kind in (PT_INTERP, PT_DYNAMIC):
            with self.subTest(kind=kind), self.assertRaisesRegex(RuntimeError, 'dynamically linked'):
                require_static_x86_64_elf(elf(kinds=(1, kind)))

    def test_rejects_wrong_architecture_class_and_truncation(self):
        with self.assertRaisesRegex(RuntimeError, 'not x86-64'):
            require_static_x86_64_elf(elf(machine=0xB7))
        with self.assertRaisesRegex(RuntimeError, 'little-endian 64-bit'):
            require_static_x86_64_elf(elf(ident=b'\x7fELF\x01\x01'))
        with self.assertRaisesRegex(RuntimeError, 'little-endian 64-bit'):
            require_static_x86_64_elf(b'#!/bin/sh\n')
        with self.assertRaisesRegex(RuntimeError, 'program headers'):
            require_static_x86_64_elf(elf()[:100])


class ExploitPayloadTests(unittest.TestCase):
    def test_exploit_embeds_the_raw_nonce_and_stays_within_the_app_bound(self):
        from issue_017 import MAX_BODY, php_write_and_echo
        exploit = php_write_and_echo(b'0123456789abcdef')
        # A bytes repr (b'...') in the payload would make the guest echo a different string.
        self.assertEqual(exploit.count(b'0123456789abcdef'), 2)
        self.assertNotIn(b"b'", exploit)
        self.assertLessEqual(len(exploit), MAX_BODY)


if __name__ == '__main__':
    unittest.main()
