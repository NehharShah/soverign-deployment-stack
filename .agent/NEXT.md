# Next issue

- Milestone: **M2 — Declarative Authority**.
- Current issue: [#24 - Bind instances to independently approved deployment grants](https://github.com/NehharShah/soverign-deployment-stack/issues/24).
- Dependency #22 (PR #109) and #23 (PR #110) are closed.
- Branch: `issue-24-deployment-grants`. PR:
  [#111](https://github.com/NehharShah/soverign-deployment-stack/pull/111). CI
  [44949903200](https://github.com/NehharShah/soverign-deployment-stack/actions/runs/44949903200)
  green on head `4d8d620`. Keep #24 open until user review and squash merge.
- Plan: `.agent/plans/deployment-grants.md`. Status: implementation and CI complete
  (13-test acceptance suite, `just check` and `just deps` green locally).
- This is host-only Rust: no KVM, hardware or network prerequisite is claimed.
