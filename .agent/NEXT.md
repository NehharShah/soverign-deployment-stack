# Next issue

- Issue: [#78 / work item 078 - connector fuzz targets](https://github.com/NehharShah/soverign-deployment-stack/issues/78).
- Blockers #31, #34, #37 closed.
- Branch: `issue-78-next`. Plan: `.agent/plans/connector-fuzzing.md`.
- Acceptance: `cargo test --locked --workspace --test issue_078 -- --nocapture`.
- Note: GitHub Actions minutes exhausted (user-confirmed): CI may fail
  unrelated to the diff; merge follows locally verified green gates at
  the exact head SHA.
