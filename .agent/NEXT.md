# Next issue

- Completed 2026-12-09: issue #209 (Gate 1) — P1 CVE-2012-1823
  end-to-end on the hosted KVM path: all four issue_209 tests green
  (run 48254639253, main 7562e9a); vulnerable=true on 5.4.1 with
  host-side sentinel write+read-back, byte-identical transaction inert
  on the pinned 5.4.3 control (5.4.2's first fix leaves the
  '='-bearing argv path open: CVE-2012-2311). Gate-1 disposition and
  ledger rows recorded (PR #247).
- In issue: #210 (Gate 2, profiles A/B/C) — first PR is the WRITTEN
  profile-B design (docs/breach-atlas/P1_PROFILE_B_DESIGN.md) reviewed
  against BASELINE_COMPARISON.md before any comparison run;
  benchmark_083.py --self-check green. Comparison legs follow on the
  hosted dispatch after the design is on main.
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
- Remaining backlog after #210: #211 (seven-lens adversarial review of
  #209/#210, reviewer-isolation disclosure), #212, #213 (M2/M3, queued
  behind the gates). #208 and #209 are complete.
  (M1 Gate 1 requires the hosted-KVM dispatch path; the M2/M3 items
  queue behind the gates).
- Standing conditions carried forward: KVM/TLC/cross-platform legs run
  only on CI dispatch for non-PR branches; ordinary PR CI intentionally
  skips them. The maintainer-owned release blockers remain in
  docs/release/oss-readiness.md.
