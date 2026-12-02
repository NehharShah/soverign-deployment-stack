# Persistence adversarial suite plan

## Purpose

Issue #47 (type: test, risk: high, phase 4): replacement must actually
remove transient payloads while honestly reporting data retained through
approved persistent stores. INV-001/004/005/011/012/014. Blocker #46
closed.

## Context

`#45` proved transient discard + generation reallocation; `#44` proved
the backing stays read-only. `#47` separates storage truths: transient
(root/scratch) really vanishes, durable (the approved record store)
really persists — and is REPORTED as retained, never erased — and the
writable-mount reuse surface refuses.

## Decisions

- **Two storage truths, both probed for real.** Transient (staged
  library/message/sentinel + rootfs paths) probed through real guest
  execution on the fresh instance; durable records (the approved HTTP
  sink, which persists across generations) asserted still present with
  their payload digests, classified
  `retained-by-approved-operation` — never `erased`.
- **Mount re-attachment refuses with known tokens** before and after
  replacement (root remount-rw, scratch bind over the executable, tmpfs
  over `/init`): the `#18` denial classifier applies; success prefixes
  fail loudly.
- **Stale-generation authority re-pinned post-replacement** (old
  message denied; the fresh one permitted) to show the fresh identity
  is not a persistence side door.
- Stack reuse unchanged (`#18`); host-side verdicts; private netns.

## Implementation Plan

1. `tests/kvm/issue_047.py`: two scenarios, 6 guest lifetimes, report
   `target/kvm/issue047-report.json`.
2. Wire `justfile test-kvm`/`test-security`, CI step, verification rows.
3. `docs/evidence/047.md`.
4. Fresh high-risk review before closure.

## Verification

`sudo env SOVEREIGN_KVM_TEST_HOST=1 unshare --net python3
tests/kvm/issue_047.py` on the disposable KVM host (CI job `kvm`). Not
executable on this macOS workspace host — recorded honestly.

## Security Impact

Pins the persistence invariant: replacement's cleanup claims never leak
onto durable stores, and durable retention is reported as a separate,
first-class risk. OBSERVED on the KVM fixture when executed.

## Rollback

Remove `tests/kvm/issue_047.py`, wiring, evidence, plan; the `#18`
fixtures are untouched.

## Progress

Implemented on `issue-47-persistence-adversarial` (this session): fresh-review fixes applied (probe bounds, re-stage ordering, trace-validation set, pre-phase)
harness + wiring + evidence.

## Outcome

Fresh review complete: four CRITICALs (probe bound, re-stage ordering,
trace-validation pairing) and all lower findings resolved. Harness
DECLARED/UNKNOWN pending its KVM-host execution (CI job). Ready for
merge at the verified head SHA.
