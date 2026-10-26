# Default-deny host gateway plan

## Purpose

Implement issue #14 from main `ae3c163` after PR #99 merged. Bind a narrowly scoped gateway experiment to the existing host launch identity and deny before any upstream connection when accepted authority is absent or mismatched.

## Context

Dependencies #8, #9 and #13 are closed. INV-001/002/005/008/009/010/014 and ADR-0001/0002/0004 apply. Authority declarations and evidence records do not grant permission by themselves. The entire guest, including its bridge, remains hostile. The host process binding, local experiment configuration, kernel/KVM and VMM are trusted.

## Progress

Verified the merge and blockers, fetched main with an explicit refspec, created a fresh issue branch and removed the stale blocked label. Implemented the Rust gateway and local fixture connector, added the real-KVM harness and opened draft PR #100. Local checks, dependencies and preparation passed. CI run 40338444597 passed all four gateway scenarios with nine guest lifetimes, plus the prior runtime suites.

## Decisions

Keep the existing echo transport explicitly separate from gateway admission. Add a concrete Rust gateway experiment using the existing authority types, with an immutable per-endpoint host-accepted snapshot and strict inner request schema over the bounded bridge message. Accept only the local fixture record-and-echo operation, an exact resource and both supported byte constraints. No general HTTP proxy, external policy language, production connector or generic provider trait is introduced.

The test sink is a locally controlled loopback TCP service recording actual connections and operations. Its fixed address comes only from trusted host setup. A denied request must not connect. The sink is an observation fixture, not authorization code. Gateway connect/send/receive phases are bounded and never retried. The full reply is validated before dispatch; response payload must exactly match the authorized bounded payload. Failure after dispatch may leave a committed fixture effect and must not be described as an authorization denial without effects.

## Discoveries

The #13 endpoint only echoes and has no accepted-policy state. Its current lock linearizes response sends against revocation; gateway dispatch must join that same critical section so revocation cannot race new admissions. Revocation waits for an already admitted, bounded operation; it cannot undo committed effects. Missing policy on restart defaults to deny. No durable business budget or production policy approval is claimed.

## Implementation Plan

Add strict gateway parsing and exact capability/operation/resource/epoch checks, with immutable host configuration and a reproducible snapshot digest. Connect it to a dedicated endpoint constructor and test driver. Add Rust negative/positive and revocation regressions. Reuse the closed bridge image for real two-guest tests including malformed requests, absent policy, guest identity forgery, replacement, revoked endpoints and stale generations. Record exact effects and preserve prior suites.

## Verification

Run `just check`, `just deps`, repository lint and `python3 tests/kvm/issue_014.py` on disposable hosted Linux KVM with jailer privileges. Require real permitted operations and zero upstream connections/effects for unauthorized cases, with healthy neighboring guests and complete teardown. Missing hardware, skipped tests, weakened assertions or unexpected effects block completion. Obtain fresh critical-risk review and record tested commits, digests, counts and prerequisites in `docs/evidence/014.md`.

## Security Impact

This adds only an explicit local fixture authority for testing. No credentials, DNS, ambient guest NIC or external service are introduced. Host-accepted fixture policy is an experiment trust root, not signed ceiling verification or controller-compromise resistance. Evidence metadata cannot authorize requests. In-memory generations do not provide durable anti-rollback or cumulative budgets. Full production admission remains future work.

## Rollback

Revoke endpoints, stop VMMs and the local sink, remove owned sockets/jails/cgroups, discard scratch and compare read-only backing hashes. Already recorded fixture effects remain in the test report. Remove the experimental fixture grant when reverting; never substitute echo mode for gateway mode.

## Outcome

Implemented in PR #100. Real hardware evidence is recorded in docs/evidence/014.md. All nine CI checks passed in run 40338444597. Fresh review independently checked the implementation, harness, source hashes and runtime evidence and found no unresolved issues. Keep #14 open and wait for user review and squash merge before starting another issue.
