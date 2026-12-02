# Next issue

- Issue: [#46 - Enforce a maximum workload instance age](https://github.com/NehharShah/soverign-deployment-stack/issues/46).
- Blocker #45 closed (#135 merged).
- Branch: `issue-46-maximum-instance-age`. PR: pending creation
  (targeting main).
- Plan: `.agent/plans/instance-age-bound.md`.
- KVM-only acceptance (`python3 tests/kvm/issue_046.py`); DECLARED/
  UNKNOWN on this macOS host until the CI KVM job runs.
- Note: GitHub Actions minutes exhausted (user-confirmed): CI may fail
  unrelated to the diff; merge follows locally verified green gates at
  the exact head SHA.
