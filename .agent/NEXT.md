# Next issue

- Completed 2026-12-09: #209 Gate 1 (P1 end-to-end on hosted KVM, PRs #219-#229,
  final squash 871c931 — the scenario manifest now imports the OBTAINED ldd
  inventory so the dynamically linked php-cgi loads inside the guest; the
  harness lost `write_stdin` in the #228 merge and was repaired in #229; serde
  1.0.229 was yanked upstream and re-pinned to 1.0.230 with the 081 pin test
  updated).
- In issue: #210 (M1, Gate 2) — plan `.agent/plans/gate2-profile-comparison.md`,
  branch `issue-210-gate2-profiles` from origin/main 871c931.
- Remaining backlog: #211, #212, #213 (queued behind Gate 2 per the roadmap).
- Standing conditions carried forward: KVM/TLC/cross-platform legs run only on
  CI dispatch for non-PR branches; ordinary PR CI intentionally skips them.
  The maintainer-owned release blockers remain in docs/release/oss-readiness.md.
