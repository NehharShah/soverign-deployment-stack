# Next issue

- Completed 2026-12-08: the Sovereign Breach Atlas M0 milestone
  (issue #206, PR #214, squash b75e616) — the twelve
  `docs/breach-atlas/` documents and the M0 evidence-schema crate,
  with the serde_json advisory failure on the previous main tip
  resolved by the serde_json 1.0.157 bump; post-merge main CI fully
  green (run 47991359971) including KVM, TLA+, dependency and delivery
  legs.
- In issue: #207 (M1 observation-provenance plus Verified gate in the
  evidence schema) — plan `.agent/plans/observation-provenance.md`,
  branch `issue-207-observation-provenance` from origin/main b75e616.
  Non-hardware; no CI dispatch leg required beyond ordinary PR CI.
- Remaining backlog after #207: #208, #209, #210, #211, #212, #213
  (M1 Gate 1 requires the hosted-KVM dispatch path; the M2/M3 items
  queue behind the gates).
- Standing conditions carried forward: KVM/TLC/cross-platform legs run
  only on CI dispatch for non-PR branches; ordinary PR CI intentionally
  skips them. The maintainer-owned release blockers remain in
  docs/release/oss-readiness.md.
