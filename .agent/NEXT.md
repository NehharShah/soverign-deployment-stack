# Next issue

- Milestone: **M2 — Declarative Authority**.
- Current issue: [#20 - Normalize manifests into an authority graph](https://github.com/NehharShah/soverign-deployment-stack/issues/20).
- Dependency #19 is closed (PR #106, `b52d585`).
- Branch: `issue-20-authority-graph`, from updated main. PR: [#107](https://github.com/NehharShah/soverign-deployment-stack/pull/107).
  Keep #20 open until user review and squash merge.
- Plan: `.agent/plans/authority-graph.md`. Status: executed locally and in CI
  (run 44667323076, all nine checks green). The normalisation checks are VERIFIED
  for the named commands; graphs remain DECLARED by definition: comparison is
  structural equality of declarations, never containment, evaluation or admission
  (INV-014).
- This is host-only Rust: no KVM, hardware or network prerequisite is claimed.
