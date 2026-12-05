# Next issue

- The 045 replacement-suite evidence arithmetic (issue #192) is
  OBSERVED and the whole hosted-KVM job is green (run 47492644500 and
  the closing SHA-pinned dispatch on this branch): 045 3/3 scenarios
  with machines complete, 046/047/048/062 green on their first-ever
  executions. PR #190 (this branch) carries the full post-publication
  CI-repair stack and closes #192; PR #191 (non-dilutive research)
  queues behind it; the maintainer-owned release blockers remain in
  docs/release/oss-readiness.md (release label; consolidated KVM round
  is now runnable by anyone on the public repository).
- Standing conditions carried forward from the completed loop:
  KVM/TLC/cross-platform legs run only on CI dispatch for non-PR
  branches; ordinary PR CI intentionally skips them.
