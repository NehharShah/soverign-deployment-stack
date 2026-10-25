# Firecracker launch experiment plan

## Purpose

Implement issue #10 from the updated main after PR #95. Find and validate a real KVM test host, then launch, inspect and stop a pinned Firecracker guest under the jailer.

## Context

Issues #5 and #9 are closed. This workspace has no `/dev/kvm`. The user explicitly requested finding a suitable host. GitHub-hosted Ubuntu is an available candidate through the repository's existing Actions access; self-hosted runner enumeration is denied by the integration. No cloud account or persistent server is being provisioned.

INV-001/002/005/008/009/010/014 and ADR-0002 apply. This is a launch/device/cleanup experiment, not evidence of complete runtime containment. Use a fresh branch from main `0dcaa2d` and a draft PR while finding the host.

## Progress

- Confirmed the local KVM prerequisite failure and existing GitHub Actions access.
- The hosted runner passed real KVM API/VM creation in run `40217078216`.
- Pinned upstream inputs and a deterministic boot fixture; four actual jailed guest scenarios passed in run `40218677697`, with inventory and cleanup evidence.
- Added 12 hardware-independent regressions. Rust checks, dependency checks and repository lint pass.
- Fresh review identified interruption/cleanup and premature-exit issues; all were fixed and independently cleared at `4f13b4e`.
- Record the run and limits, finish PR #96, and stop for user review.

## Decisions

Do not infer KVM availability from the runner label. Require an actual KVM_CREATE_VM ioctl, then an actual jailed guest boot. Keep repository tokens read-only and checkout credentials unpersisted. Never run untrusted PR code on a persistent privileged self-hosted runner. No secrets, external services or production credentials are needed.

## Discoveries

Runner inventory API returns HTTP 403, but existing hosted workflows run successfully. Upstream Firecracker requires readable/writable KVM and privileges for the jailer; installing the binary alone cannot supply virtualization.

## Implementation Plan

Verify the candidate host first. Pin and checksum Firecracker, jailer, kernel and fixture bytes. Add the issue-specific Python integration harness, isolated jail/cgroup lifecycle, guest/device observations, explicit prerequisite failures and cleanup assertions. Record evidence and limitations, obtain fresh adversarial review, then make the PR ready for user review.

## Verification

Run the local missing-KVM negative case. On the hosted runner, require the real launch harness, guest readiness, device inventory and cleanup evidence. Missing hardware, jailer failures, missing observations, timeouts or surviving processes/sockets must fail. Run repository checks and independent review before handoff.

## Security Impact

The host, kernel/KVM, VMM and jailer remain trusted. The fixture is controlled test input. No NIC, metadata identity, guest secrets, host mount passthrough or outbound capability is introduced. Nested virtualization is a test-host property, not production platform support.

## Rollback

Terminate only processes created by this experiment, remove only its private socket/jail/cgroup paths and verify absence. Revert experiment code/workflow changes if necessary. No service, grant, credential or persistent cloud resource is created.

## Outcome

The runner prerequisite is resolved and the bounded launch experiment is verified. Full evidence is in `docs/evidence/010.md`. PR #96 remains open for user review; issue #10 stays open until its approved merge. No later issue has been started, and no production containment claim is made.
