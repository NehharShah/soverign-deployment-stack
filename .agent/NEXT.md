# Next issue

- Issue: [#81 / work item 081 - supply-chain hardening](https://github.com/NehharShah/soverign-deployment-stack/issues/81).
- Blockers #7 and #54 closed.
- Branch: `issue-81-next`. Plan: `.agent/plans/supply-chain-hardening.md`.
- Acceptance: `cargo test --locked --workspace --test issue_081 -- --nocapture`;
  `./scripts/check.sh` (required by the issue body).
- Note: GitHub Actions minutes exhausted (user-consented): CI may fail
  unrelated to the diff; merge follows locally verified green gates at
  the exact head SHA.
