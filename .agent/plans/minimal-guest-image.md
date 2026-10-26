# Minimal guest image plan

## Purpose

Implement issue #12 after PR #97 merged as `ae6b1b9`. Build a controlled minimal root image and test read-only backing, fresh scratch, absence of inherited host mounts and rejection of unexpected files.

## Context

Dependency #10 is closed. Issue #11 is also merged. INV-001/002/005/008/009/010/014 and ADR-0002/0004 apply. Root immutability means persistent backing cannot be changed by the guest; it does not protect guest memory from its compromised kernel. Production image distribution, approval and application lifecycle remain later work.

## Progress

Created `issue-12-minimal-guest-image` from updated main and removed #12's stale blocked label. Verified Debian bookworm e2fsprogs 1.47.0-2+b2 package hashes against Packages.xz and signed InRelease using the installed Debian archive keyring. Exact package/member hashes are committed. The workspace has no KVM; disposable hosted Ubuntu provides the required real hardware tests.

## Decisions

Use established e2fsprogs tools to assemble ext4 offline, without privileged host mounts. A Rust image crate validates a closed file inventory, normalizes ownership/timestamps and verifies image bytes. A minimal static Rust init/probe mounts proc/sys/dev and a size-bounded, nodev/nosuid/noexec tmpfs scratch, then performs explicit negative writes. Python remains preparation/VM orchestration and observation only.

Firecracker receives one root drive with is_read_only=true; the backing file is root-owned and mode0444. Test both filesystem writes and a raw block write after attempting to clear the guest's read-only flag. Compare backing digests after teardown. Run two guests from the same image and require scratch to start empty each time.

## Discoveries

mke2fs copies source inode ownership and timestamps. Fixed filesystem UUID/hash seed and build time alone are insufficient: normalize every inode with pinned debugfs, verify the resulting inventory/content and require two independent rebuild digests to match. Host libc/loader dependencies remain part of the recorded build environment; do not claim arbitrary-toolchain reproducibility.

## Implementation Plan

Add the Rust recipe/validator and guest initializer/probe, pinned tool preparation and a real issue_012 harness. Preserve #10/#11 regression suites. Add negative inventory tests for unexpected credentials, symlinks and modified executable bytes. Record exact tested artifacts/counts, obtain fresh high-risk review, push one PR and wait for user review.

## Verification

Run just check/deps, repository lint, two controlled image rebuilds and real-KVM root/scratch scenarios. Missing prerequisites, malformed evidence, successful forbidden writes, leaked VMMs or mismatched digests fail. No mock or absent-tool result counts as a forbidden-operation test. Fresh review is required before readiness.

## Security Impact

Host tools/kernel/KVM/VMM, controller and approved input bytes remain trusted. Guest root/kernel may be malicious; only bounded fixture probes are exercised. Mount flags alone do not prove backing immutability. Scratch can hold interpreted malicious data despite noexec. No credentials, external NIC, MMDS or host filesystem passthrough is configured.

## Rollback

Stop owned VMMs, remove their private jail/socket/cgroup paths and discard guest RAM scratch. Remove only explicitly owned build staging/output paths. Existing launch and transport behavior remains unchanged by default. No persistent cloud resource or external service authority is created.

## Outcome

Implementation and hardware validation pending.
