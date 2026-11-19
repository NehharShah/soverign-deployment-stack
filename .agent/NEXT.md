# Next issue

- Milestone: **M1 - RCE Containment Vertical Slice**.
- Current issue: [#17 - Add a local PHP fixture with demonstrable RCE](https://github.com/NehharShah/soverign-deployment-stack/issues/17).
- Dependency #15 is closed; #16 closed. PR #102 merged as `3fd3906`.
- Branch: `issue-17-php-rce-fixture`, from updated main. PR: [#103](https://github.com/NehharShah/soverign-deployment-stack/pull/103). Keep #17 open until user review and squash merge.
- Real KVM is available on disposable hosted Ubuntu; the workspace has no `/dev/kvm`.
- Status: awaiting review. The static PHP pin is filled and CI runs `prepare_rce.py` and `issue_017.py`; results are in `docs/evidence/017.md`. Open: the PHP pin is single-origin (provenance), and the fresh high-risk review required by AGENTS section 6 has not been done.
