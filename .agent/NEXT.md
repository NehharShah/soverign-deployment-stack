# Next issue

- Milestone: **M1 - RCE Containment Vertical Slice**.
- Current issue: [#18 - Test containment after real guest RCE](https://github.com/NehharShah/soverign-deployment-stack/issues/18).
- Dependency #16 is closed (PR #102, `3fd3906`); #17 is closed (PR #103, `5b4a572`).
- Branch: `issue-18-post-rce-containment`, from updated main. PR: [#105](https://github.com/NehharShah/soverign-deployment-stack/pull/105).
  Keep #18 open until user review and squash merge.
- Real KVM is available on disposable hosted Ubuntu; the workspace has no `/dev/kvm`.
- Plan: `.agent/plans/post-rce-containment.md`. Status: executed in CI
  (run 44534880359, all checks green, post-review hardening included); evidence
  in `docs/evidence/018.md`. Open: user review and the fresh high-risk review
  (AGENTS section 6) before #18 can close.
