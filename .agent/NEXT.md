# Next issue

- Milestone: **M1 - RCE Containment Vertical Slice**.
- Current issue: [#17 - Add a local PHP fixture with demonstrable RCE](https://github.com/NehharShah/soverign-deployment-stack/issues/17).
- Dependency #15 is closed; #16 closed. PR #102 merged as `3fd3906`.
- Branch: `issue-17-php-rce-fixture`, from updated main. PR: pending. Keep #17 open until user review and squash merge.
- Real KVM is available on disposable hosted Ubuntu; the workspace has no `/dev/kvm`.
- Blocked for completion: fill + verify the static PHP sha256 pin in `tests/kvm/artifacts.json`, then run `python3 tests/kvm/issue_017.py` on the KVM host and record results in `docs/evidence/017.md`.
