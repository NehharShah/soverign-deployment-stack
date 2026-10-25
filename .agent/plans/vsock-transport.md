# Vsock transport experiment plan

## Purpose

Implement issue #11 from main `310b2f1`, the squash merge of PR #96. Validate bounded host/guest communication without a guest NIC and reject attempts to cross instance or lifetime boundaries.

## Context

Issue #10 is closed. A disposable GitHub-hosted Ubuntu KVM runner is available and already runs the real jailer lifecycle suite. The workspace itself still lacks KVM. INV-001/002/005/008/009/010/014 and ADR-0002/0004 apply. This is an experiment, not the guest bridge (#13), authorization gateway (#14), or production identity system (#23).

## Progress

- Confirmed PR #96 merged and created `issue-11-vsock-transport` from updated main.
- Read upstream Firecracker v1.17.0 vsock protocol: guest CID 2 connections map only to the configured VMM's Unix socket prefix and destination port. Host connections use CONNECT followed by a bounded acknowledgement.

## Decisions

Reuse the tested jailer lifecycle with optional vsock configuration; keep the original no-vsock fixture and issue #10 regressions intact. Use two concurrent guests with separate private jail/socket paths, instance generations and host endpoint records. Guest claims never select another endpoint or establish identity. Validate accepted Unix peer PID/UID against the live, host-owned VMM record. Revocation closes active channels and removes the endpoint; replacement gets a fresh generation/path even if the CID is reused.

Use a test-only Rust guest fixture with safe upstream vsock/nix APIs and forbidden unsafe source. Keep its dependencies locked and audited separately from the dependency-free product library. A Python test endpoint validates length-prefixed, deadline-bounded records and exact schema; no general proxy, filesystem lookup or downstream service access is implemented. The guest's control protocol is test instrumentation, not a production trusted bridge.

## Discoveries

Firecracker uses userspace AF_UNIX/AF_VSOCK mediation rather than the host's AF_VSOCK namespace. Guest destination CIDs and claimed principal fields must never be treated as host identity. Unix path permissions and peer credentials protect the per-instance host record; a reused CID alone cannot reactivate a stale binding.

## Implementation Plan

Add failing helper tests for bounded framing, strict claim checks and endpoint lifetime. Build the locked static guest fixture and record its build/input/output hashes. Add real two-guest KVM scenarios for both directions, source/destination CID forgery, false principals, alternate paths/ports, oversized frames and stale generations/connections. Extend required CI and local commands, record evidence and obtain fresh adversarial review. Open one PR and stop for user review.

## Verification

Run helper tests locally, the existing four lifecycle scenarios and the new vsock harness on real KVM. Require no guest NIC/MMDS or host filesystem passthrough; corroborate guest inventory with the VMM API. Preserve per-scenario results and cleanup. Missing hardware, guest errors, false success, timeouts or leaked paths/processes fail. Run Rust checks, dependency audits, repository lint and independent review.

## Security Impact

Host/KVM/VMM and the test controller remain trusted. Guest metadata is hostile; endpoint and process/generation bindings are host-owned. This cannot certify host-escape resistance, malicious-kernel virtqueue manipulation, production identity, semantic authorization or RCE containment. SIGKILL/host failure still relies on runner disposal.

## Rollback

Revoke test endpoints, close accepted streams, stop both owned VMMs and remove only their private socket/jail/cgroup paths. No external service, credential, policy grant or persistent cloud resource exists. Revert the experiment changes without changing the previous launch evidence.

## Outcome

The initial four transport scenarios and four launch scenarios passed real KVM run 40221074170. Fresh review found a HIGH interruption cleanup defect; guaranteed runner cleanup and local regressions now address it. Two real guest cancellation scenarios and final reviewer clearance are pending. Follow-up review found nested cleanup deferral could abandon remaining resources; cancellation is now retained until every resource is attempted. Local helper count is 24. GitHub limits notices per step, so bounded per-scenario annotations now include compact machine lifecycle records; complete reports remain in the artifact.
