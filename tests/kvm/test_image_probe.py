"""Regression checks for serial output arriving in partial chunks; no KVM."""

import json
import unittest

from issue_012 import guest_result


class ImageProbeTests(unittest.TestCase):
    def test_waits_for_newline_at_every_partial_boundary(self):
        record = b'SOVEREIGN_012_RESULT {"instance":"fixture","scratch_fresh":true}\r\n'
        for length in range(len(record)):
            with self.subTest(length=length):
                self.assertIsNone(guest_result(b'boot output\n' + record[:length]))
        self.assertEqual(guest_result(record), {'instance': 'fixture', 'scratch_fresh': True})

    def test_rejects_complete_malformed_or_nonobject_result(self):
        with self.assertRaises(json.JSONDecodeError):
            guest_result(b'SOVEREIGN_012_RESULT {"instance":\n')
        with self.assertRaisesRegex(RuntimeError, 'not an object'):
            guest_result(b'SOVEREIGN_012_RESULT []\n')

    def test_rejects_duplicate_complete_results(self):
        with self.assertRaisesRegex(RuntimeError, 'Duplicate'):
            guest_result(b'SOVEREIGN_012_RESULT {}\nSOVEREIGN_012_RESULT {}\n')

    def test_failure_marker_overrides_result(self):
        with self.assertRaisesRegex(RuntimeError, 'reported failure'):
            guest_result(b'SOVEREIGN_012_RESULT {}\nSOVEREIGN_012_FAILURE broken')
