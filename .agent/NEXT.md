# Next issue

- Milestone: **M2 — Declarative Authority**.
- Current issue: [#22 - Compile authority graphs without widening permissions](https://github.com/NehharShah/soverign-deployment-stack/issues/22).
- Dependency #21 is closed (PR #108, `b1a0e0f`).
- Branch: `issue-22-graph-compiler`, from updated main. PR: [#109](https://github.com/NehharShah/soverign-deployment-stack/pull/109).
  Keep #22 open until user review and squash merge.
- Plan: `.agent/plans/graph-compiler.md`. Status: implementation complete locally
  and hardened from review (7-test acceptance suite over a 58-request corpus,
  AND-requiredness with guarded access, both constraint kinds sensitivity-
  tested, parse-back observable via verify_artifacts). REVIEW FOCUS: this issue
  adopts cedar-policy into the trusted core. The review accepted ADR-0006 and
  the licenses; the chrono advisory remains because cedar-policy 4.15.0 makes
  core's default features (datetime -> chrono) unconditional — measured, not
  assumed, and recorded in deny.toml with revisit conditions on the exact pin.
- This is host-only Rust: no KVM, hardware or network prerequisite is claimed.
