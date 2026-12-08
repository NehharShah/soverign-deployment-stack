# Next issue

- Completed 2026-12-08 (same day): Breach Atlas M0 (#206, PR #214,
  squash b75e616) and M1 schema (#207, PR #217, squash 8af0f7f) with
  post-merge main CI fully green on both tips (runs 47991359971 and
  47995030170, KVM/TLA/delivery included). The M1 fresh review's HIGH
  (serde as a second public constructor) is closed with Serialize-only
  token/evidence types; recorded in ADVERSARIAL_REVIEW.md (M1 section).
- In issue: #208 (M1 Gate-1 general vulnerable-app runtime adapter,
  lanes L1/L2) — plan `.agent/plans/breach-atlas-runtime-adapter.md`,
  branch `issue-208-breach-atlas-runtime-adapter`. Host-side shipped:
  scenario-application recipe import (digest pins + structural
  no-loader check; guest-image 14 Linux checks), the php-cgi 5.4.1
  obtainable-artifact probe (two byte-identical musl-static CGI builds,
  X-BUILD named failure path) wired into the CI KVM job with evidence
  retention, and pin-schema refusal tests (mutable tags, off-meter
  digests). Phase A dispatch resolves whether the artifact exists;
  KVM suite (lifecycle + clean-start) follows on the same branch once
  the probe result is real. TypeScript numbering: none — KVM suite
  will be `tests/kvm/issue_208.py`.
- Remaining backlog after #208: #209–#213 (Gate 1 requires
  hosted-KVM dispatch; NVD/upstream range confirmation for P1 is a
  precondition before #209 executes).
- Standing conditions carried forward: KVM/TLC/cross-platform legs run
  only on CI dispatch for non-PR branches; ordinary PR CI intentionally
  skips them. The maintainer-owned release blockers remain in
  docs/release/oss-readiness.md.
