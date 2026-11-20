# Next issue

- Milestone: **M2 — Declarative Authority**.
- Current issue: [#22 - Compile authority graphs without widening permissions](https://github.com/NehharShah/soverign-deployment-stack/issues/22).
- Dependency #21 is closed (PR #108, `b1a0e0f`).
- Branch: `issue-22-graph-compiler`, from updated main. PR: pending until local
  checks pass and the PR is opened. Keep #22 open until user review and squash
  merge.
- Plan: `.agent/plans/graph-compiler.md`. Status: implementation complete locally
  (6-test acceptance suite, subset gate with widened counterexamples, `just check`
  and `just deps` green). REVIEW FOCUS: this issue adopts cedar-policy into the
  trusted core, including the unmaintained-upstream chrono advisory and the
  documented deny.toml exceptions — the fresh review must accept them explicitly.
- This is host-only Rust: no KVM, hardware or network prerequisite is claimed.
