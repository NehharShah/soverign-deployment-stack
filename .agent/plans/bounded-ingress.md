# Bounded HTTP ingress plan

## Purpose

Implement issue #15 from main `6bc44f8` after PR #100 merged. Route a bounded local HTTP request to one intended guest application without exposing a general socket tunnel or management channel.

## Context

Dependency #14 is closed. INV-001/002/005/008/009/010/014 and ADR-0001/0002/0004 apply. The host launch binding, protected Firecracker Unix socket and fixed route configuration are trusted; HTTP clients and the entire guest, including application responses, are untrusted. Linux/KVM hardware is available only on disposable hosted CI.

## Progress

Verified merge and dependency, fetched main explicitly, created the fresh branch and removed the stale blocked label. Implemented Rust ingress, strict app records, the guest app fixture and the real KVM harness. Opened draft PR #101. Local checks, dependencies and controlled builds passed; CI run 40346752227 passed all three ingress scenarios with seven guest lifetimes and the prior runtime suites.

## Decisions

Use the existing Rust transport crate and a maintained HTTP parser for a deliberately narrow local HTTP/1.1 POST route. Bind only loopback; require one exact Host, literal `/echo`, canonical Content-Length and a small body. Reject unknown headers, transfer encoding, upgrades, CONNECT, absolute-form URLs, encoded/path variants and duplicate headers. Close after one request; never forward HTTP headers or raw HTTP streams.

Resolve the route only from trusted host state. Capture the VMM socket inode and process binding, verify both before forwarding and authenticate the connected Unix peer. Send only `CONNECT 8000` to Firecracker, then a bounded versioned application record; client bytes never choose the socket, CID, port, path or handshake. The host constructs a fixed HTTP response from a validated bounded body, with no guest-selected headers/status or upgrade.

Add a small Rust guest application fixture on port 8000, independently of the existing control port 7000 and gateway port 7001. Its controlled malformed/delayed reply modes test hostile response handling. Keep existing bridge/image behavior and prior suites. No general NIC, host mount, external listener, TLS deployment or production ingress claim is introduced.

## Discoveries

The existing host gateway accepts guest-to-host connections. Ingress requires the opposite Firecracker Unix handshake and must verify the VMM peer rather than trusting a pathname or guest claim. Revocation must bound already admitted work and stop new requests; completed application effects cannot be undone.

## Implementation Plan

Implement strict HTTP admission, fixed application framing, protected per-instance routing and bounded listener lifecycle in Rust. Add a driver and test-only guest application, record source/output provenance, extend CI with issue_015.py and document exact limits. Test valid two-guest routing, host/path/parser confusion, size/time limits, management tunnel attempts, hostile replies, revocation and replacement. Obtain fresh high-risk review.

## Verification

Run `just check`, `just deps`, repository lint and the real KVM suite on disposable Linux x86_64 with cgroup v2/root jailer privileges. Require an actual HTTP-to-guest roundtrip, no application dispatch for rejected requests, untouched gateway/management state, bounded hostile replies and complete teardown with unchanged O_RDONLY roots. Missing hardware, skipped tests, effects on the wrong destination or weakened invariants block completion. Record counts, hashes, tested commits and prerequisites in docs/evidence/015.md.

## Security Impact

Ingress explicitly enables a bounded response data channel to local callers. Allowed responses can disclose guest-readable data; no information-flow secrecy claim follows. One fixed guest app endpoint is reachable, never arbitrary host sockets or gateway/control ports. Host compromise and malicious VMM remain outside the threat model. Instance generation is host-owned, without durable anti-rollback or production approval claims.

## Rollback

Revoke the ingress listener, wait for bounded admitted operations, close clients, stop owned VMMs and remove private sockets/jails/cgroups. Discard scratch and compare root backing bytes. No external resources or credentials are created; completed application effects and returned responses cannot be undone.

## Outcome

Implemented in PR #101 with exact hardware evidence in docs/evidence/015.md. All nine CI checks passed in run 40346752227. Fresh review independently verified implementation, harness, source hashes and runtime evidence with no unresolved findings. Keep #15 open and wait for user review and squash merge before starting another issue.
