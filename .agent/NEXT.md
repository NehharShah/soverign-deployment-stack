# Next issue

- Issue: [#82 / work item 084 - the complete automated attack matrix](https://github.com/NehharShah/soverign-deployment-stack/issues/82).
- Blockers #18/#31/#34/#37/#43/#47/#48/#77/#78/#79 all closed.
- Branch: `issue-82-next`. Plan: `.agent/plans/attack-matrix-aggregate.md`.
- Acceptance: `python3 tests/kvm/issue_084.py` (the KVM leg: `sudo env
  SOVEREIGN_KVM_TEST_HOST=1 unshare --net python3 tests/kvm/issue_084.py`);
  `./scripts/check.sh`.
- Note: GitHub Actions minutes exhausted (user-consented): CI may fail
  unrelated to the diff; merge follows locally verified green gates at
  the verified head SHA. KVM legs stay DECLARED/UNKNOWN until CI runs
  again (macOS has no /dev/kvm; the guest leg FAILS there honestly).
