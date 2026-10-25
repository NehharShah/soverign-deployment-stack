# Next issue

- Milestone: **M1 - RCE Containment Vertical Slice**.
- Current issue: [#10 - Validate Firecracker launch and cleanup on a KVM host](https://github.com/NehharShah/soverign-deployment-stack/issues/10).
- Dependencies #5 and #9 are closed. PR #95 was squash-merged as `0dcaa2d`. Real KVM access and jailed guest boot were observed on GitHub-hosted Ubuntu; the cloud workspace itself still has no `/dev/kvm`.
- Branch: `issue-10-firecracker-kvm`, created from that updated main; PR #96. Keep #10 open and this pointer on #10 until the user reviews and merges its PR.
