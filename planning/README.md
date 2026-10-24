# Execution backlog

GitHub issues are canonical after publication. GitHub API access was denied at bootstrap, so all **93** issue bodies (001–085, R01–R05, H01–H03), dependency/status metadata, 9 milestones and label definitions are preserved here. Until publication, `backlog.json` is the canonical status/dependency registry. Do not infer that local completion means a GitHub issue was created or closed.

001–007 are completed bootstrap deliverables with evidence in `docs/bootstrap-evidence.md`; 008 is the next open issue. M0 research documents are complete, but runtime choices/novelty are hypotheses with explicit kill gates. M1 is current; no runtime milestone is complete.

```sh
python3 scripts/validate-planning.py
./scripts/create-github-issues.sh --dry-run
./scripts/create-github-issues.sh --publish
```

Publishing is explicitly requested in the founding brief. The script first checks repository/API access, then creates missing labels/milestones and issues in dependency order with stable markers. It resolves logical IDs to real GitHub numbers and adds blocking references. Reruns find markers including closed issues; a local map is only a convenience, not trusted canonical remote state. Closed bootstrap items are closed only with their evidence reference. An interrupted run can be resumed without duplicate creation. If a creation response is lost before a bootstrap issue is closed, its open remote state is preserved and reported for manual reconciliation rather than risking reversal of a human reopening. Existing remote issues, labels and milestones are never rewritten on rerun. This avoids losing concurrent human edits from a stale preflight snapshot. Local content drift is reported for manual reconciliation. Generated boundaries establish script ownership for discovery; they do not authorize overwriting remote edits. Run only one publisher for this repository across all machines. A local lock prevents simultaneous runs from the same checkout; GitHub offers no atomic marker uniqueness, so cross-host publishers must be serialized. A partial GitHub failure must be reported; never infer 93 remote issues from 93 local bodies.

Issue verification commands naming future targets are specifications for that issue to create, not checks already executed. Do not run a filtered zero-test command and claim acceptance. The original numbered phases extend beyond the requested phase label vocabulary; milestone labels preserve sequence while phase:4 groups later pre-enterprise work. `blocked` means a dependency or external prerequisite is unresolved, not “missing hardware for a future optional task.”
