# Next issue

- Milestone: **M2 — Declarative Authority**.
- Current issue: [#19 - Add a strict versioned deployment manifest](https://github.com/NehharShah/soverign-deployment-stack/issues/19).
- Dependency #18 is closed (PR #105, `eb51c9d`); #8 and #9 long closed.
- Branch: `issue-19-versioned-manifest`, from updated main. PR: [#106](https://github.com/NehharShah/soverign-deployment-stack/pull/106).
  Keep #19 open until user review and squash merge.
- Plan: `.agent/plans/versioned-manifest.md`. Status: executed locally and in CI
  (run 44650219843, all checks green; post-review hardening committed). The parser
  checks are VERIFIED for the named commands; a parsed manifest itself is DECLARED
  by definition — never evaluation, admission or evidence (INV-014).
- This is host-only Rust: no KVM, hardware or network prerequisite is claimed.
