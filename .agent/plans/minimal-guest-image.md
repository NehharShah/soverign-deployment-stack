# Minimal guest image plan

## Purpose

Implement issue #12 after PR #97 merged as `ae6b1b9`. Build a controlled minimal root image and test read-only backing, fresh scratch, absence of inherited host mounts and rejection of unexpected files.

## Context

Dependency #10 is closed. Issue #11 is also merged. INV-001/002/005/008/009/010/014 and ADR-0002/0004 apply. Root immutability means persistent backing cannot be changed by the guest; it does not protect guest memory from its compromised kernel. Production image distribution, approval and application lifecycle remain later work.

## Progress

Created `issue-12-minimal-guest-image` from updated main and removed #12's stale blocked label. Verified Debian bookworm e2fsprogs 1.47.0-2+b2 package hashes against Packages.xz and signed InRelease using the installed Debian archive keyring. Exact package/member hashes are committed. The workspace has no KVM; disposable hosted Ubuntu provides the required real hardware tests.

## Decisions

Use established e2fsprogs tools to assemble ext4 offline, without privileged host mounts. A Rust image crate validates a closed file inventory, normalizes ownership/timestamps and verifies image bytes. A minimal static Rust init/probe mounts proc/sys/dev and a size-bounded, nodev/nosuid/noexec tmpfs scratch, then performs explicit negative writes. Python remains preparation/VM orchestration and observation only.

The normal disk-root launch receives one root drive. The issue #12 experiment additionally attaches an unmounted read-only alias of that exact backing file solely for a raw-write probe; the backing file is root-owned and mode0444. Test filesystem writes and require a raw write through the unmounted alias to fail with EPERM after a successful BLKROSET call; the driver-level read-only state must remain set. Verify both live VMM backing descriptors are O_RDONLY. Compare backing digests after teardown. Run two guests from the same image and require scratch to start empty each time.

## Discoveries

mke2fs copies source inode ownership and timestamps. Fixed filesystem UUID/hash seed and build time alone are insufficient: normalize every inode with pinned debugfs, verify the resulting inventory/content and require two independent rebuild digests to match. Host libc/loader dependencies remain part of the recorded build environment; do not claim arbitrary-toolchain reproducibility.

The first real boot exposed kernel-created devtmpfs; init now validates and remounts that instance with nosuid/noexec. A mounted-block write returned EBUSY even after clearing the guest flag, so it did not exercise the VMM boundary. The unmounted alias avoids that kernel guard while exposing no additional backing bytes; it is test instrumentation, not a production device recommendation. A subsequent run disproved the assumption that BLKROSET clears all guest read-only state: Linux keeps a separate GD_READ_ONLY flag set by virtio_blk. Correct the erroneous expected EIO to EPERM and require the effective flag to remain set. Retain the independent host O_RDONLY checks and unchanged-byte assertion. Explicitly limit the result to guest-kernel denial and host configuration; malicious-kernel raw-virtio testing remains unimplemented. This corrects the probe assumption, not the immutable-backing requirement.

The final validation also caught a serial framing race: detecting the result prefix did not mean the full JSON line had arrived. Wait for the terminating newline and parse a single snapshot; reject malformed complete records. Four hardware-independent regressions cover partial boundaries and invalid output.

## Implementation Plan

Add the Rust recipe/validator and guest initializer/probe, pinned tool preparation and a real issue_012 harness. Preserve #10/#11 regression suites. Add negative inventory tests for unexpected credentials, symlinks and modified executable bytes. Record exact tested artifacts/counts, obtain fresh high-risk review, push one PR and wait for user review.

## Verification

Run just check/deps, repository lint, two controlled image rebuilds and real-KVM root/scratch scenarios. Missing prerequisites, malformed evidence, successful forbidden writes, leaked VMMs or mismatched digests fail. No mock or absent-tool result counts as a forbidden-operation test. Fresh review is required before readiness.

## Security Impact

Host tools/kernel/KVM/VMM, controller and approved input bytes remain trusted. Guest root/kernel may be malicious; only bounded fixture probes are exercised. Mount flags alone do not prove backing immutability. Scratch can hold interpreted malicious data despite noexec. No credentials, external NIC, MMDS or host filesystem passthrough is configured.

## Rollback

Stop owned VMMs, remove their private jail/socket/cgroup paths and discard guest RAM scratch. Remove only explicitly owned build staging/output paths. Existing launch and transport behavior remains unchanged by default. No persistent cloud resource or external service authority is created.

## Outcome

Implemented in PR #98. Local just check/deps and repository lint pass. Run 40251218768 attempt 2 passed three image checks with two real guest lifetimes, plus the existing four lifecycle and six transport scenarios. Both controlled CI image builds matched, forbidden writes failed, live VMM backing descriptors were read-only, backing digests were unchanged, and scratch was fresh after replacement. Fresh review independently cleared the bounded evidence with no unresolved findings. The initial attempt timed out in an existing #11 fixture; unchanged rerun passed, and the timeout is recorded rather than hidden. See docs/evidence/012.md for exact commits/artifacts and limitations. Await user review and squash merge; do not start the next issue.
