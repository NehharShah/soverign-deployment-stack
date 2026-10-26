# Controlled outbound operation plan

## Purpose

Implement issue #16 from main `002c6a6` after PR #101 merged. Allow one exact local HTTP fixture operation and observe actual host connection attempts, while rejecting other destinations, methods, paths and resources before dialing.

## Context

Dependency #14 is closed. INV-001/002/005/008/009/010/014 and ADR-0001/0002/0004 apply. The #14 gateway already establishes host identity, immutable fixture acceptance and revocation; this issue adds a concrete HTTP fixture operation without a general proxy or provider interface. The whole guest remains untrusted.

## Progress

Verified merge and dependency, fetched main explicitly, created the fresh branch and removed the stale blocked label. Implemented the fixed Rust HTTP operation and traced real-KVM harness. Opened draft PR #102. Local checks, dependencies, controlled builds and real local IPv4/IPv6 tracer calibrations passed. CI run 40356936178 passed all three outbound scenarios with six guest lifetimes and 23 approved dial observations.

## Decisions

Add a separate host-selected HTTP fixture mode to existing fixture policy. Preserve the earlier framed operation and its strict schema. HTTP mode requires an exact destination claim, POST method, literal `/records` path and the existing exact capability/resource/generation. The dial uses only the host-owned SocketAddr; client strings never go through DNS or URI resolution. Accept only loopback fixture configuration. Bind connector semantics and fixed method/path into the policy digest.

Construct one bounded HTTP/1.1 request with host-owned headers and payload bytes. Require a bounded exact 200 response with one canonical length and matching payload; deny redirects, ambiguous framing, upgrades and oversized/slow responses. Reuse httparse. No retries, credentials, TLS bypass or production service integration. Plain HTTP applies only to the explicitly local experiment, not an external production connector.

Use strace to observe connect syscalls for each real Rust gateway process, requiring exact agreement with the approved endpoint and admitted operations. Run issue_016.py in a fresh network namespace with loopback only, assigning controlled metadata/internal test addresses locally. Trap listeners make accidental wrong dials observable without contacting third parties. Missing tracing, malformed/incomplete traces or extra/unapproved connections fail the harness.

## Discoveries

The earlier framed sink observes received operations but not attempted connections elsewhere. Kernel syscall traces supply a separate dial observation for this bounded run. Dispatch failure can follow a committed effect; preserve FAILED versus pre-dispatch DENIED and never retry automatically. Direct guest-network and genuine-RCE containment remain later experiments.

## Implementation Plan

Implement the fixed HTTP fixture connector and mode-specific request parsing in Rust, add a host test driver and bounded parser/dispatch tests, then add traced endpoint orchestration and real KVM probes. Preserve existing gateway, bridge, image and ingress suites. Record exact effects, dial traces, digests, lifecycle and scope in docs/evidence/016.md. Obtain fresh high-risk review.

## Verification

Run `just check`, `just deps`, repository lint and `python3 tests/kvm/issue_016.py` inside the required isolated network namespace on disposable hosted Linux x86_64 KVM with cgroup v2/root jailer privileges. Test real permitted POST operations, distinct destination/method/path/resource denial, IPv4/IPv6 metadata/internal claims, absent authority, hostile redirects/replies and cleanup. Validate trace parsing with independent malformed/unapproved examples and positive observed dials. Missing hardware, skips, trace gaps, wrong effects or broader authority block completion.

## Security Impact

Only one locally controlled record-and-echo operation is accepted. Loopback itself is not treated as permission: exact policy, identity and semantic matching still precede connection. The host and local fixture configuration are trusted. The operation can still record attacker-chosen allowed payloads. No TLS, credential, signed approval, durable budget or arbitrary malicious-kernel claim is established.

## Rollback

Revoke endpoints, stop VMMs and local fixtures, wait for tracer/driver teardown and discard the isolated network namespace. Remove only owned sockets/jails/cgroups and compare O_RDONLY backing digests. Preserve observed effects and traces as evidence; completed writes cannot be undone by revocation.

## Outcome

Implemented in PR #102 with exact hardware evidence in docs/evidence/016.md. All nine CI checks passed in run 40356936178. Fresh review independently verified implementation, tracing, source hashes and complete runtime evidence with no unresolved findings. Keep #16 open and wait for user review and squash merge before starting another issue.
