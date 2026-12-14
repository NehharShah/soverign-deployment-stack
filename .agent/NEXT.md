# Next issue

- Completed 2026-12-14: issue #211 (M1 seven-lens adversarial review)
  — three fresh reviewer contexts (lenses 1–2 / 3–4 / 5–7; isolation
  at group level, disclosed exactly) found 2 CRITICAL + 6 HIGH
  findings on the #210 Gate-2 bundle: the identical-authority
  precondition compared the wrong corpus and its ABORT never existed;
  profile B's application never ran while its rows said DENIED
  (INV-014); A/B exploit probes could not succeed by construction;
  cross-profile binary digests differ per build; profile A's egress
  row was a compiled-in string; the Gate-2 numbers existed only as a
  7-day CI artifact (now committed raw under runs/ with errata); and
  demo-live.yml (public executing RCE recipes behind a quick tunnel,
  M0-F2 policed only by doc wording) is removed. PUBLICATION_POLICY
  refusal recorded; Gate 2 remains NOT PASSED with binding re-run
  conditions in ADVERSARIAL_REVIEW.md. Gate 1 re-confirmed.
- Remaining backlog: #212 (M2 scenario runs + runner generality —
  inherits the Gate-2 re-run conditions as binding prerequisites),
  #213 (M3).
- Standing conditions carried forward: KVM/TLC/cross-platform legs run
  only on CI dispatch for non-PR branches; ordinary PR CI intentionally
  skips them. The maintainer-owned release blockers remain in
  docs/release/oss-readiness.md.
