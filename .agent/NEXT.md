# Next issue

- Milestone: **M2 — Declarative Authority**.
- Current issue: [#23 - Bind workload identity to trusted host state](https://github.com/NehharShah/soverign-deployment-stack/issues/23).
- Dependency #14 (PR #101) and #20 (PR #107) are closed; #22 landed as `a87003d`.
- Branch: `issue-23-workload-identity`, from updated main. PR: [#110](https://github.com/NehharShah/soverign-deployment-stack/pull/110).
  Keep #23 open until user review and squash merge.
- Plan: `.agent/plans/identity-registry.md`. Status: implementation complete locally
  (15-test acceptance suite, `just check` and `just deps` green). Identity is
  structurally derived from host facts — no presentation path exists (INV-010).
- This is host-only Rust: no KVM, hardware or network prerequisite is claimed.
