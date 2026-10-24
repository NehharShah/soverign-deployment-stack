#!/usr/bin/env python3
"""Validate the durable issue DAG, completion evidence, and local doc links."""
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SECTIONS = ('Problem', 'Outcome', 'Dependencies', 'Scope', 'Non-goals',
            'Security Invariants', 'Architecture / Standards', 'Acceptance Criteria',
            'Negative / Attack Cases', 'Verification', 'Documentation', 'Definition of Done')


def ordered(items):
    by_id = {i['id']: i for i in items}
    if len(by_id) != len(items):
        raise ValueError('duplicate logical issue ID')
    result, visiting, visited = [], set(), set()

    def visit(issue_id):
        if issue_id not in by_id:
            raise ValueError(f'unknown dependency {issue_id}')
        if issue_id in visiting:
            raise ValueError(f'dependency cycle at {issue_id}')
        if issue_id in visited:
            return
        visiting.add(issue_id)
        for dep in by_id[issue_id]['depends_on']:
            visit(dep)
        visiting.remove(issue_id)
        visited.add(issue_id)
        result.append(by_id[issue_id])

    for item in sorted(items, key=lambda i: i['priority']):
        visit(item['id'])
    return result


def next_issue(items):
    states = {i['id']: i['status'] for i in items}
    candidates = [i for i in items if i['status'] == 'open'
                  and all(states.get(d) == 'closed' for d in i['depends_on'])]
    return min(candidates, key=lambda i: i['priority']) if candidates else None


def validate(root=ROOT):
    items = json.loads((root / 'planning/backlog.json').read_text())
    expected = {f'{n:03}' for n in range(1, 86)} | {f'R{n:02}' for n in range(1, 6)} | {f'H{n:02}' for n in range(1, 4)}
    if {i['id'] for i in items} != expected or len(items) != 93:
        raise ValueError('expected exactly 001–085, R01–R05 and H01–H03')
    ordered(items)
    priorities = [i['priority'] for i in items]
    if len(set(priorities)) != len(priorities):
        raise ValueError('duplicate priority')
    labels = {i['name'] for i in json.loads((root / 'planning/labels.json').read_text())}
    milestones = {i['title'] for i in json.loads((root / 'planning/milestones.json').read_text())}
    by_id = {i['id']: i for i in items}
    for item in items:
        if item['status'] not in {'open', 'closed', 'blocked'}:
            raise ValueError(f'invalid status {item["id"]}')
        if len(set(item['depends_on'])) != len(item['depends_on']):
            raise ValueError(f'duplicate blocker {item["id"]}')
        if not set(item['labels']) <= labels or item['milestone'] not in milestones:
            raise ValueError(f'invalid metadata {item["id"]}')
        if not all(re.fullmatch(r'INV-00[1-9]|INV-01[0-5]', inv) for inv in item['invariants']):
            raise ValueError(f'invalid invariant {item["id"]}')
        if item['status'] == 'closed':
            if any(by_id[d]['status'] != 'closed' for d in item['depends_on']):
                raise ValueError(f'closed issue with open blocker {item["id"]}')
            if not (root / item.get('completion_evidence', 'MISSING')).is_file():
                raise ValueError(f'missing completion evidence {item["id"]}')
        text = (root / item['body']).read_text()
        for heading in SECTIONS:
            if f'## {heading}\n' not in text:
                raise ValueError(f'missing {heading} in {item["id"]}')
        if f'# {item["id"]} — {item["title"]}' not in text:
            raise ValueError(f'title mismatch {item["id"]}')
        for dep in item['depends_on']:
            if f']({dep}.md)' not in text:
                raise ValueError(f'missing dependency link {item["id"]}->{dep}')
    nxt = next_issue(items)
    if nxt and f'**{nxt["id"]} — {nxt["title"]}**' not in (root / '.agent/NEXT.md').read_text():
        raise ValueError('NEXT does not point to highest-priority unblocked issue')
    # Only local Markdown targets; external availability and anchors are not asserted.
    for path in root.rglob('*.md'):
        if any(part in {'.git', 'target', '.local'} for part in path.relative_to(root).parts):
            continue
        for target in re.findall(r'\]\(([^\s)]+)', path.read_text()):
            if target.startswith(('https://', 'http://', '#', 'mailto:')):
                continue
            target = target.split('#')[0]
            if not (path.parent / target).exists():
                raise ValueError(f'broken local link {path.relative_to(root)} -> {target}')
    return items


if __name__ == '__main__':
    try:
        items = validate()
        nxt = next_issue(items)
        print(f'PASS: {len(items)} issue bodies; acyclic dependencies; metadata, evidence references and local links; next={nxt["id"] if nxt else "none"}')
    except (ValueError, KeyError, OSError) as exc:
        raise SystemExit(f'FAIL: {exc}')
