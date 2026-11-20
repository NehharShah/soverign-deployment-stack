# Next issue

- Milestone: **M2 — Declarative Authority**.
- Current issue: [#20 - Normalize manifests into an authority graph](https://github.com/NehharShah/soverign-deployment-stack/issues/20).
- Dependency #19 is closed (PR #106, `b52d585`).
- Branch: `issue-20-authority-graph`, from updated main. PR: pending until local
  checks pass and the PR is opened. Keep #20 open until user review and squash merge.
- Plan: `.agent/plans/authority-graph.md`. Status: implementation complete locally
  (11-test acceptance suite and `just check` green). The graph is DECLARED by
  definition: comparison is structural equality of declarations, never containment,
  evaluation or admission (INV-014).
- This is host-only Rust: no KVM, hardware or network prerequisite is claimed.
