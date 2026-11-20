# Next issue

- Milestone: **Research — policy engine gate (issue #21)**.
- Current issue: [#21 - Evaluate Cedar and OPA for gateway authorization](https://github.com/NehharShah/soverign-deployment-stack/issues/21).
- Dependency #20 is closed (PR #107, `c086f8f`); #6 is closed.
- Branch: `issue-21-policy-engine-evaluation`, from updated main. PR: pending until
  local checks pass and the PR is opened. Keep #21 open until user review and squash
  merge.
- Plan: `.agent/plans/policy-engine-evaluation.md`. Status: executable comparison
  complete locally (15/15 identical final decisions, determinism, fail-closed
  mapping, forbidden-IO enforcement, WASM bundle); ADR-0006 selects Cedar with OPA
  obligations documented. Research only: no engine ships or enters the core.
