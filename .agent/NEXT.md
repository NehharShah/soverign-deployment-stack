# Next issue

- Issue: [#75 / work item 075 - fully self-hosted deployment](https://github.com/NehharShah/soverign-deployment-stack/issues/75).
- Blockers #74, #64, #67, #72 closed.
- Branch: `issue-75-next`. Plan: `.agent/plans/self-hosted-architecture.md`.
- Acceptance: `cargo test --locked --workspace --test issue_075 -- --nocapture`;
  `./scripts/check.sh` (required by the issue body).
- Note: GitHub Actions minutes exhausted (user-confirmed): CI may fail
  unrelated to the diff; merge follows locally verified green gates at
  the exact head SHA.
