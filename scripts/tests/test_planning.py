import copy
import contextlib
import io
import importlib.util
import json
import shutil
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('publisher', ROOT / 'scripts/publish_issues.py')
publisher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publisher)


class GraphTests(unittest.TestCase):
    def item(self, id, deps=(), priority=1, status='open'):
        return dict(id=id, depends_on=list(deps), priority=priority, status=status)

    def test_cycle_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'cycle'):
            publisher.planning.ordered([self.item('a', ['b']), self.item('b', ['a'])])

    def test_unknown_dependency_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'unknown dependency'):
            publisher.planning.ordered([self.item('a', ['missing'])])

    def test_duplicate_id_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            publisher.planning.ordered([self.item('a'), self.item('a')])

    def test_next_uses_open_status_dependencies_and_priority(self):
        items = [self.item('done', status='closed'), self.item('blocked', ['missing'], 0),
                 self.item('later', ['done'], 9), self.item('first', ['done'], 2)]
        self.assertEqual(publisher.planning.next_issue(items)['id'], 'first')

    def test_dependency_order_does_not_follow_numbering(self):
        items = [self.item('063', ['069'], 1), self.item('069', priority=2)]
        self.assertEqual([i['id'] for i in publisher.planning.ordered(items)], ['069', '063'])


class FakeGitHub:
    """Stateful API fixture with allocated issue numbers unrelated to logical IDs."""
    def __init__(self):
        self.labels, self.milestones, self.issues = [], [], []
        self.writes = 0
        self.fail_once_after_issue = None
        self.deny_read = False

    def api(self, endpoint, method='GET', data=None):
        if method == 'GET':
            if self.deny_read:
                raise RuntimeError('API denied')
            return dict(full_name='NehharShah/soverign-deployment-stack', has_issues=True,
                        permissions={'push': True})
        self.writes += 1
        kind = endpoint.split('/')[-1]
        if method == 'POST':
            if kind == 'labels':
                self.labels.append(copy.deepcopy(data)); return copy.deepcopy(data)
            if kind == 'milestones':
                row = dict(data, number=len(self.milestones) + 10)
                self.milestones.append(row); return copy.deepcopy(row)
            if kind == 'issues':
                row = dict(data, number=len(self.issues) + 101, state='open')
                row['labels'] = [{'name': value} for value in data['labels']]
                self.issues.append(row)
                if self.fail_once_after_issue == len(self.issues):
                    self.fail_once_after_issue = None
                    raise RuntimeError('response lost after server created issue')
                return copy.deepcopy(row)
        if method == 'PATCH' and '/issues/' in endpoint:
            row = next(i for i in self.issues if i['number'] == int(kind))
            row.update(copy.deepcopy(data))
            if 'labels' in data:
                row['labels'] = [{'name': value} for value in data['labels']]
            return copy.deepcopy(row)
        raise AssertionError((endpoint, method))

    def pages(self, endpoint):
        if '/milestones' in endpoint: return copy.deepcopy(self.milestones)
        if '/labels' in endpoint: return copy.deepcopy(self.labels)
        if '/issues' in endpoint: return copy.deepcopy(self.issues)
        raise AssertionError(endpoint)


class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / 'repo'
        shutil.copytree(ROOT, self.root, ignore=shutil.ignore_patterns('.git', 'target', '__pycache__', 'github-map.json'))
        self.gh = FakeGitHub()

    def tearDown(self):
        self.temp.cleanup()

    def publish(self):
        with contextlib.redirect_stdout(io.StringIO()):
            publisher.publish(self.root, self.gh, 'NehharShah/soverign-deployment-stack')

    def test_publish_is_idempotent_and_links_real_numbers(self):
        self.publish()
        self.publish()
        self.assertEqual(len(self.gh.issues), 93)
        self.assertEqual(len(self.gh.labels), 33)
        self.assertEqual(len(self.gh.milestones), 9)
        mapping = json.loads((self.root / 'planning/github-map.json').read_text())
        issue008 = next(i for i in self.gh.issues if i['number'] == mapping['008'])
        self.assertIn(f'Blocked by #{mapping["007"]}', issue008['body'])
        self.assertNotIn('blocked', [x['name'] for x in issue008['labels']])
        self.assertEqual(sum(i['state'] == 'closed' for i in self.gh.issues), 7)

    def test_resume_after_lost_creation_response_has_no_duplicates(self):
        # Open item: rerun must find server-owned marker even without local mapping.
        self.gh.fail_once_after_issue = 8
        with self.assertRaisesRegex(RuntimeError, 'response lost'):
            self.publish()
        self.publish()
        self.assertEqual(len(self.gh.issues), 93)
        self.assertEqual(len({publisher.MARKER.search(i['body']).group(1) for i in self.gh.issues}), 93)

    def test_preserves_human_notes_and_remote_reopen(self):
        self.publish()
        self.gh.issues[0]['body'] += '\nHuman review notes retained.\n'
        self.gh.issues[0]['state'] = 'open'
        self.publish()
        self.assertTrue(self.gh.issues[0]['body'].endswith('Human review notes retained.\n'))
        self.assertEqual(self.gh.issues[0]['state'], 'open')

    def test_existing_remote_content_is_never_overwritten(self):
        self.publish()
        self.gh.issues[0]['title'] = 'Maintainer revised title'
        self.gh.issues[0]['body'] += '\nConcurrent human notes.\n'
        snapshot = copy.deepcopy(self.gh.issues)
        before = self.gh.writes
        self.publish()
        self.assertEqual(self.gh.writes, before)
        self.assertEqual(self.gh.issues, snapshot)

    def test_preflight_denial_does_not_mutate(self):
        self.gh.deny_read = True
        with self.assertRaisesRegex(RuntimeError, 'denied'):
            self.publish()
        self.assertEqual(self.gh.writes, 0)

    def test_duplicate_markers_abort_before_mutation(self):
        self.publish()
        self.gh.issues.append(copy.deepcopy(self.gh.issues[0]))
        before = self.gh.writes
        with self.assertRaisesRegex(RuntimeError, 'duplicate remote'):
            self.publish()
        self.assertEqual(self.gh.writes, before)

    def test_missing_generated_bounds_abort_before_mutation(self):
        self.publish()
        self.gh.issues[0]['body'] = '<!-- sovereign:issue:001 -->\nHand edited body.'
        before = self.gh.writes
        with self.assertRaisesRegex(RuntimeError, 'boundaries'):
            self.publish()
        self.assertEqual(self.gh.writes, before)


if __name__ == '__main__':
    unittest.main()
