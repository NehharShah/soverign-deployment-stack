"""Offline checks of the issue-021 comparison harness: corpus gates, the builtin
filter and the fail-closed mapping are testable without OPA, network or Cargo."""

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts' / 'research'))

import compare_policy_engines as harness

CORPUS = ROOT / 'tests' / 'research' / 'policy-corpus'


class BuiltinFilterTests(unittest.TestCase):
    def test_forbidden_builtins_are_removed_including_uuid(self):
        for name in ('http.send', 'net.lookup_ip_addr', 'crypto.sha256', 'uuid.parse',
                     'uuid.rfc4122', 'opa.runtime', 'regex.is_valid', 'graphql.parse'):
            self.assertFalse(harness.keep_builtin({'name': name}), f'{name} kept')

    def test_evaluation_builtins_are_kept(self):
        for name in ('count', 'is_number', 'is_object', 'sum', 'object.get'):
            self.assertTrue(harness.keep_builtin({'name': name}), f'{name} removed')

    def test_the_dead_uuid_comma_entry_is_gone(self):
        self.assertFalse(any(prefix.endswith(',') for prefix in harness.FORBIDDEN_BUILTIN_PREFIXES),
                        'a prefix with a trailing comma can never match')

    def test_the_print_family_is_removed_including_printf(self):
        # Intended: the print-family prefix removes debug output side effects
        # entirely; 'printf' being caught is documented behavior, not overreach.
        for name in ('print', 'printf'):
            self.assertFalse(harness.keep_builtin({'name': name}), f'{name} kept')


class FailClosedMappingTests(unittest.TestCase):
    def test_only_explicit_allow_allows(self):
        self.assertEqual(harness.final_decision('allow'), 'allow')
        for observed in ('deny', 'error', 'undefined', None, 'crash'):
            self.assertEqual(harness.final_decision(observed), 'deny',
                             f'{observed!r} did not fail closed')


class CorpusGateTests(unittest.TestCase):
    def test_the_real_corpus_passes_its_own_gate(self):
        cases = json.loads((CORPUS / 'cases.json').read_text())['cases']
        self.assertEqual(len(harness.corpus_ids(cases)), 15)

    def test_empty_corpus_is_refused(self):
        with self.assertRaises(RuntimeError):
            harness.corpus_ids([])

    def test_duplicate_case_ids_are_refused(self):
        case = {'id': 'a', 'expect': 'deny', 'cedar': 'deny', 'opa': 'deny'}
        with self.assertRaises(RuntimeError):
            harness.corpus_ids([case, dict(case)])

    def test_cases_without_expected_taxonomy_are_refused(self):
        for missing in ('cedar', 'opa'):
            case = {'id': 'a', 'expect': 'deny', 'cedar': 'deny', 'opa': 'deny'}
            case.pop(missing)
            with self.assertRaises(RuntimeError):
                harness.corpus_ids([case])

    def test_expected_final_and_taxonomy_are_consistent(self):
        """An allow final decision requires allow classifications on both engines;
        a deny final never requires an allow anywhere (fail-closed corpus)."""
        cases = json.loads((CORPUS / 'cases.json').read_text())['cases']
        for case in cases:
            if case['expect'] == 'allow':
                self.assertEqual((case['cedar'], case['opa']), ('allow', 'allow'),
                                 case['id'])
            else:
                self.assertNotIn('allow', (case['cedar'], case['opa']), case['id'])
                self.assertEqual(harness.final_decision(case['cedar']), 'deny', case['id'])
                self.assertEqual(harness.final_decision(case['opa']), 'deny', case['id'])

    def test_the_corpus_declares_no_model_block(self):
        """The model block duplicated capability facts and could drift silently."""
        self.assertNotIn('model', json.loads((CORPUS / 'cases.json').read_text()))


if __name__ == '__main__':
    unittest.main()