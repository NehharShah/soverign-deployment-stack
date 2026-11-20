# Next issue

- Milestone: **M2 — Declarative Authority**.
- Current issue: [#19 - Add a strict versioned deployment manifest](https://github.com/NehharShah/soverign-deployment-stack/issues/19).
- Dependency #18 is closed (PR #105, `eb51c9d`); #8 and #9 long closed.
- Branch: `issue-19-versioned-manifest`, from updated main. PR: pending until local
  checks pass and the PR is opened. Keep #19 open until user review and squash merge.
- Plan: `.agent/plans/versioned-manifest.md`. Status: implementation complete locally
  (13-test acceptance suite and `just check` green); runtime status is DECLARED by
  definition — a manifest is a declaration, never authority or evidence (INV-014).
- This is host-only Rust: no KVM, hardware or network prerequisite is claimed.
