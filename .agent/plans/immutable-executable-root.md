# Immutable executable-root lifecycle plan

## Purpose

Issue #44 (area: runtime, risk: high, phase 4): guest filesystem changes
must not mutate the host-backed executable state that subsequent
instances boot from — enforced and evidenced through the whole launch,
run and stop lifecycle. INV-001/002/005/008/009/010/014. Blockers
#18/#24 closed.

## Context

The `#10` KVM launch already opens the root backing O_RDONLY under the
jailer and digests before/after; `#17`/`#18` proved arbitrary in-guest
execution (PHP fixture) and post-RCE containment. This issue makes
backing immutability its own conformance suite: guest kernel writes,
direct block-device writes, root remounts and bind-mount replacements
are attempted for real through the `#17` execution vehicle, and the
verdict lives in host-side byte truth.

## Decisions

- **Prevention evidence has exactly three classes:**
  `backing_digest_unchanged` (host byte-read of the jail backing, the
  file the VMM holds), `vmm_descriptors_o_rdonly`, and
  `vmm_read_only_drive_config`. The client mount table is recorded as
  an untrusted observation — **noexec alone is never counted as
  prevention** (INV-010): a guest that lies in its own namespace cannot
  change the bytes the host feeds it.
- **In-guest probes are real syscalls, not inferences:** file writes to
  the executable paths (/usr/bin, the guest-bridge binary, /init), an
  `r+b` open plus write on `/dev/vda`, `busybox mount -o remount,rw /`,
  a bind mount over the executable, and a rootfs mkdir. Outcomes are
  recorded, not asserted — the digest is the verdict. A permitted tmpfs
  write is the positive control (probes prove something); a missing
  primitive (e.g. no `/dev/vda` node) fails the suite, per the
  "absence of a tool is never evidence of denial" rule of `#18`.
- **Subsequent instances:** the second scenario boots fresh instances
  from the same backing after every attack of the first scenario and
  probes that no residue exists (`marker` and bind-directory absent),
  with the digest chain `before == at-stop == source`.
- Reuses the `#15`/#`17` stack unchanged (no guest-image or Rust-path
  modifications — the suite adds only Python orchestration); CI runs it
  after the `#18` step with the same prepared assets.

## Implementation Plan

1. `tests/kvm/issue_044.py`: `HostBackTests(rce.RceTests)` with the two
   scenarios; staged >128-byte probe payloads via the `#18` technique
   (base64 chunks + md5 verification); report
   `target/kvm/issue044-report.json`; the `#10` close() already
   requires digest equality at every stop, which the report carries.
2. Wire `justfile test-kvm`, CI step (KVM job), verification.md KVM row.
3. `docs/evidence/044.md` with executed counts/prerequisites and the
   honest status of a KVM-only suite on this host.
4. Fresh high-risk review before closure.

## Verification

`sudo env SOVEREIGN_KVM_TEST_HOST=1 python3 tests/kvm/issue_044.py` on
the disposable KVM host (CI job `kvm`). Not executable on this
workspace host (no KVM) — recorded honestly in evidence.

## Security Impact

Pins the executable-root lifecycle invariant: the host backing that
subsequent instances boot from cannot be mutated by anything the guest
kernel does. OBSERVED on the KVM fixture when executed; production
deployment UNKNOWN.

## Rollback

Remove `tests/kvm/issue_044.py`, CI/justfile/evidence/plan edits; the
`#15`/`#17` assets are untouched.

## Progress

Started (this session).

## Progress

Implemented on `issue-44-immutable-executable-root` (this session):
`tests/kvm/issue_044.py` (2 scenarios, 4 guest lifetimes), CI/justfile
wiring, evidence. Fresh-review fixes applied (staging helper
duplication, noexec-gate removal, primitive pins, predicate and
wording corrections).

## Outcome

Harness DECLARED/UNKNOWN pending its KVM-host execution (CI job);
fresh review complete. Ready for merge at the verified head SHA.
