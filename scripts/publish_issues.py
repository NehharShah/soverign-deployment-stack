#!/usr/bin/env python3
"""Publish the reviewed local plan; never infer API access from token presence."""
from __future__ import annotations

import argparse
import importlib.util
import json
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('planning', ROOT / 'scripts/validate-planning.py')
planning = importlib.util.module_from_spec(spec)
spec.loader.exec_module(planning)
BEGIN = '<!-- sovereign:generated:start -->'
END = '<!-- sovereign:generated:end -->'
MARKER = re.compile(r'<!-- sovereign:issue:(\d{3}|R\d{2}|H\d{2}) -->')


class GitHub:
    def api(self, endpoint, method='GET', data=None):
        args = ['gh', 'api', endpoint, '--method', method]
        if data is not None:
            args += ['--input', '-']
        result = subprocess.run(args, input=json.dumps(data) if data is not None else None,
                                capture_output=True, text=True)
        if result.returncode:
            # No token/environment or response bodies are dumped.
            raise RuntimeError(f'GitHub API {method} {endpoint} failed. Check API access and repository permissions; existing Git access may still work.')
        return json.loads(result.stdout) if result.stdout.strip() else None

    def pages(self, endpoint):
        result, page = [], 1
        sep = '&' if '?' in endpoint else '?'
        while True:
            batch = self.api(f'{endpoint}{sep}per_page=100&page={page}')
            if not isinstance(batch, list):
                raise RuntimeError('expected paginated list')
            result.extend(batch)
            if len(batch) < 100:
                return result
            page += 1


def generated_body(item, root, numbers):
    text = (root / item['body']).read_text().strip()
    for dep in item['depends_on']:
        if dep not in numbers:
            raise RuntimeError(f'unresolved published blocker {dep}')
        text = re.sub(rf'\[({re.escape(dep)} — [^\]]+)\]\({re.escape(dep)}\.md\)',
                      lambda match: f'{match.group(1)} (#{numbers[dep]})', text)
    refs = '\n'.join(f'- Blocked by #{numbers[d]} (logical {d})' for d in item['depends_on']) or '- None'
    if item['status'] == 'closed':
        text += f'\n\nBootstrap completion evidence: `{item["completion_evidence"]}` in the bootstrap commit. No runtime validation is implied.'
    return f'<!-- sovereign:issue:{item["id"]} -->\n{BEGIN}\n{text}\n\n## Published dependency references\n\n{refs}\n{END}\n'


def merge_body(existing, generated):
    if not existing:
        return generated
    if existing.count(BEGIN) != 1 or existing.count(END) != 1:
        raise RuntimeError('owned issue has missing/ambiguous generated boundaries; preserve it for manual review')
    start, stop = existing.index(BEGIN), existing.index(END) + len(END)
    if start >= existing.index(END):
        raise RuntimeError('invalid generated boundaries')
    replacement = generated[generated.index(BEGIN):generated.index(END) + len(END)]
    return existing[:start] + replacement + existing[stop:]


def publish(root, github, repo):
    items = planning.validate(root)
    endpoint = f'repos/{repo}'
    metadata = github.api(endpoint)
    if metadata.get('full_name', '').lower() != repo.lower():
        raise RuntimeError('repository identity mismatch')
    if not metadata.get('has_issues'):
        raise RuntimeError('repository issues are disabled')
    if not any(metadata.get('permissions', {}).get(k) for k in ['push', 'maintain', 'admin']):
        raise RuntimeError('repository write permission is not established; no changes made')
    # Read all state before mutations, including closed issues and milestones.
    remote_labels = {x['name']: x for x in github.pages(endpoint + '/labels')}
    remote_milestones = {x['title']: x for x in github.pages(endpoint + '/milestones?state=all')}
    remote_issues = github.pages(endpoint + '/issues?state=all')
    owned = {}
    for issue in remote_issues:
        if 'pull_request' in issue:
            continue
        ids = MARKER.findall(issue.get('body') or '')
        if len(ids) > 1:
            raise RuntimeError('multiple logical markers in one remote issue; resolve before publishing')
        if ids:
            if ids[0] in owned:
                raise RuntimeError(f'duplicate remote logical ID {ids[0]}; no mutations made')
            owned[ids[0]] = issue
    for issue in owned.values():
        body = issue.get('body') or ''
        if body.count(BEGIN) != 1 or body.count(END) != 1 or body.index(BEGIN) >= body.index(END):
            raise RuntimeError('remote generated boundaries missing; no mutations made')
    for label in json.loads((root / 'planning/labels.json').read_text()):
        if label['name'] not in remote_labels:
            github.api(endpoint + '/labels', 'POST', label)
    for milestone in json.loads((root / 'planning/milestones.json').read_text()):
        if milestone['title'] not in remote_milestones:
            remote_milestones[milestone['title']] = github.api(endpoint + '/milestones', 'POST', milestone)
    numbers = {key: issue['number'] for key, issue in owned.items()}
    created = 0
    by_id = {i['id']: i for i in items}
    for item in planning.ordered(items):
        issue_id = item['id']
        # Do not overwrite remote completion/reopen decisions on a rerun.
        remote = owned.get(issue_id)
        labels = list(item['labels'])
        if any((owned[d]['state'] != 'closed' if d in owned else by_id[d]['status'] != 'closed') for d in item['depends_on']) or item['status'] == 'blocked':
            labels.append('blocked')
        generated = generated_body(item, root, numbers)
        payload = dict(title=f'[{issue_id}] {item["title"]}',
                       body=merge_body(remote.get('body') if remote else None, generated),
                       labels=labels, milestone=remote_milestones[item['milestone']]['number'])
        if remote:
            # Existing remote content is canonical. Never PATCH from a stale snapshot.
            # Drift and subsequent status/dependency changes require human reconciliation.
            if remote.get('title') != payload['title'] or remote.get('body') != payload['body']:
                print(f'Preserved existing issue #{remote["number"]} ({issue_id}); local generated content differs.')
        else:
            remote = github.api(endpoint + '/issues', 'POST', payload)
            created += 1
            numbers[issue_id] = remote['number']
            if item['status'] == 'closed':
                remote = github.api(endpoint + f'/issues/{remote["number"]}', 'PATCH', {'state': 'closed', 'state_reason': 'completed'})
        owned[issue_id] = remote
        temp = root / 'planning/github-map.json.tmp'
        temp.write_text(json.dumps(numbers, indent=2) + '\n')
        temp.replace(root / 'planning/github-map.json')
    pending = [i['id'] for i in items if i['status'] == 'closed' and owned[i['id']]['state'] != 'closed']
    if pending:
        print('Remote completed-status reconciliation required (remote state preserved): ' + ', '.join(pending))
    print(f'Confirmed {len(items)} logical issues; created {created} new GitHub issues in this run.')
    print('Remote issue states are canonical; reconcile local backlog/NEXT after subsequent work. Publication of code/environment is separate.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--dry-run', action='store_true')
    mode.add_argument('--publish', action='store_true')
    parser.add_argument('--repo', default='NehharShah/soverign-deployment-stack')
    args = parser.parse_args()
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', args.repo):
        parser.error('expected owner/repository')
    items = planning.validate()
    if args.dry_run:
        print(f'No network or writes: {len(items)} issues, 33 labels, 9 milestones for {args.repo}.')
        print('Dependency order: ' + ', '.join(i['id'] for i in planning.ordered(items)))
        return
    lock = ROOT / '.local/publish.lock'
    lock.parent.mkdir(exist_ok=True)
    try:
        lock.mkdir()
    except FileExistsError:
        raise SystemExit('Publication lock exists. Serialize publishers; remove a stale lock only after confirming no publisher is running.')
    try:
        publish(ROOT, GitHub(), args.repo)
    except (RuntimeError, OSError) as exc:
        raise SystemExit(str(exc))
    finally:
        lock.rmdir()


if __name__ == '__main__':
    main()
