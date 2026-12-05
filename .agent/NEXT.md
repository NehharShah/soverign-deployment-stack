# Next issue

- Issue #192 (open): repair the 045 replacement-suite evidence
  arithmetic revealed by the first hosted-KVM execution. Instrument
  (fixture-app `trail` control + `permitted()` request plans) and the
  corrected arithmetic are staged on `fix-ci-hygiene`, stacked after
  head 567850c; the hosted-KVM CI dispatch on that branch is the
  verification vehicle. PR #190 carries the whole post-publication
  CI-repair stack and stays unmerged until the KVM leg is green; PR
  #191 (non-dilutive research) is queued behind it.
- Natural follow-on after a green round: docs/evidence/045.md records
  the OBSERVED transition with the trail result, then merge #190 at
  the verified head SHA, then #191.
- Standing conditions carried forward from the completed loop:
  - The release readiness blockers live in
    `docs/release/oss-readiness.md` (private vulnerability reporting
    is now ENABLED with the repository public; consolidated KVM round
    and release label remain maintainer-owned).
  - The R6 billing condition from the completed loop is resolved in
    practice by the public repository using free hosted runners.
- KVM/TLC/cross-platform legs run only on CI dispatch for non-PR
  branches; ordinary PR CI intentionally skips them.
