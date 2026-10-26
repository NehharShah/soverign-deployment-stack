# Untrusted Rust guest bridge plan

## Purpose

Implement issue #13 from main `bf56373` after PR #98 merged. Provide a minimal Rust request/response client over vsock with explicit version, length and time bounds. Host-established identity remains authoritative when the client is replaced or bypassed.

## Context

Dependencies #11 and #12 are closed. INV-001/002/005/008/009/010/014 and ADR-0002/0004 apply. The existing host endpoint is a bounded echo experiment, not the default-deny gateway planned in #14. Do not introduce external service operations, credentials or policy approval here.

## Progress

Verified the merge and dependencies. Refreshed origin/main explicitly because this checkout's fetch configuration only tracks origin/HEAD. Created the issue branch at the actual merged main and removed the stale blocked label.

## Decisions

Share framing and versioned request/reply schemas between host and guest in a small Rust protocol crate. Require version 1 without negotiation or a legacy fallback; migrate the existing experimental fixture and its negative tests together. The guest client makes one request per connection to fixed host CID 2/port 7001, with bounded connect, send and receive phases. No retry, DNS, TCP fallback, credential or authorization logic belongs in the bridge.

Use the #12 closed image recipe with one explicit optional bridge binary, hashed like init. A separate Rust test initializer controls real bridge child processes and raw hostile senders. Replace the guest-visible bridge using an in-memory bind mount of the hostile fixture, leaving backing bytes immutable, and require host identity/generation and denial behavior to remain unchanged. The replacement is deliberately inside the already untrusted guest.

## Discoveries

The starting endpoint had bounded frames but no protocol version. Guest principal/CID are checked claims; PID/UID/process birth and generation remain host-owned. The host echo response is only transport evidence, not a capability grant.

Fresh review identified stale host/builder provenance in preparation. Rebuild both executables explicitly, snapshot/recheck source inputs and keep a separate host-driver artifact. Real runs exposed mixed Firecracker/guest stdout; route VMM logs to a private bounded jail file before boot and retain it separately. Firecracker truncated writes are denied by the framing deadline rather than immediate host EOF; test that exact result and retain direct Unix EOF coverage. macOS mock peers must retain their read half during replies because XNU rejects timeout changes after full shutdown.

## Implementation Plan

Add shared framing/schema and the one-shot Rust guest bridge, migrate host and existing probes to explicit version 1, extend the explicit image input list, and add a dedicated preparation/real-KVM harness. Preserve earlier launch, transport and image suites. Add request/response/version/length/truncation/deadline regressions and real replacement/bypass checks. Obtain fresh high-risk review before readiness.

## Verification

Run just check/deps and repository lint. Run issue_013.py on disposable hosted Linux x86_64 KVM with cgroup v2 and root jailer privileges. Require successful bridge exchanges plus actual unknown-version, malformed/truncated length, timeout, forged identity and replacement denials; healthy subsequent requests must still work. Missing hardware, skipped tests, leaks or changed host backing fail. Record exact tested inputs, output digests, counts and timestamps in docs/evidence/013.md.

## Security Impact

The complete guest, bridge binary and local caller are untrusted. Host endpoint binding, parser, kernel/KVM/VMM and pinned build inputs remain trusted. No new external authority is added. Fixed guest destinations are convenience, not a security boundary. Guest-side checks cannot substitute for host validation. No malicious-kernel or production gateway claim follows from these bounded probes.

## Rollback

Revoke endpoints, stop owned VMMs and remove private sockets/jails/cgroups. Discard guest RAM and replacement mounts; compare root backing bytes after stop. Remove only owned staging outputs. No persistent external resources or credentials are created.

## Outcome

Implemented in PR #99. Run 40265948207 passed all jobs, including three bridge scenarios with six real guests and all #10–#12 regressions. Local just check/deps and repository lint passed. Fresh review independently cleared the tested tree and runtime evidence with no unresolved findings; the medium provenance finding is resolved. Exact commits, artifacts, counts and limits are recorded in docs/evidence/013.md. Keep #13 open and wait for user review and squash merge before starting another issue.
