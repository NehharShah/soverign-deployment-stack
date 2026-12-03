# Next issue

- Issue: [#68 / work item 066 - Terraform provider V0](https://github.com/NehharShah/soverign-deployment-stack/issues/68).
- Blockers #58 and #59 closed.
- Branch: `issue-68-next`. Plan: `.agent/plans/terraform-provider.md`.
- Acceptance: `cargo test --locked --workspace --test issue_066 -- --nocapture`.
- Note: GitHub Actions minutes exhausted (user-confirmed): CI may fail
  unrelated to the diff; merge follows locally verified green gates at
  the exact head SHA.
- Reconciliation note (fresh review LOW-2): origin/main's 469-Unix
  row undercounted by one; the 476-Unix count on this branch is the
  measured exact (067's 6 tests + 066's count corrections).
