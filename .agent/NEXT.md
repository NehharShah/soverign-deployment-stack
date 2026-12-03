# Next issue

- Issue: [#80 / work item 080 - Kani feasibility spike](https://github.com/NehharShah/soverign-deployment-stack/issues/80).
- Blocker #79 closed.
- Branch: `issue-80-next`. Plan: `.agent/plans/kani-feasibility.md`.
- Acceptance: `cargo test --locked --workspace --test issue_080 -- --nocapture`;
  `./scripts/check.sh` (required by the issue body).
- Note: GitHub Actions minutes exhausted (user-consented): CI may fail
  unrelated to the diff; merge follows locally verified green gates at
  the exact head SHA.
