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
- Completed 2026-12-18: issue #212 (M2 P2/P3 scenario runs) pending
  only the fresh adversarial review + evidence PR — CI run 50272884398
  (head f203f4a8c61ab5807121d467fe8ec584c522bf0c) carries the FULL
  matrix: P2VulnerableTests/P2ControlTests/P3VulnerableTests/
  P3ControlTests ALL true, replaced_legs {}. Bundle
  runs/issue212-report.json (sha256 be926163…) committed verbatim;
  ledger rows appended (P2 EXECUTED replaces X-BUILD, P3 EXECUTED
  replaces X-REACH); docs/evidence/212.md written; generality
  statement (three application classes, private-lab scope, diversity
  claim withheld) in P2_P3_RUN_DESIGN.md. The executed-leg ratchets
  are PRs #314–#322; the two former "blockers" were the fixture's own
  MAX_BODY truncation and shell field-splitting of an unquoted payload
  argv tail (never httpd). Gate 2 conditions remain untouched.
- Remaining backlog: #213 (M3). 2026-12-20: P5 (CVE-2014-6271)
  EXECUTED on run 50608837239 (re-bundle after fresh review; 0 CRITICAL,
  1 HIGH + 1 MEDIUM resolved), bundle runs/issue213-report.json sha256
  d321047d…; docs/evidence/213.md; 2026-12-21: P7 (CVE-2019-10149)
  EXECUTED (PR #326 → 1574eaa) and P4 (CVE-2014-0160) EXECUTED via the
  compiled in-guest client (PR #327 → 2417369); the P4 bundle f61e8806…
  superseded d321047d…; four of the 10 M3 bundles remain (P6/P8/P9/P10).
  2026-12-22: P6 (CVE-2017-7494) exploit lane shipped on
  issue-213-m3-p6 (import lanes green runs 50946859250/50959899448;
  the SMB1 client + payload module landed in acaf3ad, first graded
  dispatch 50978306068 in flight).
- Standing conditions carried forward: KVM/TLC/cross-platform legs run
  only on CI dispatch for non-PR branches; ordinary PR CI intentionally
  skips them. The maintainer-owned release blockers remain in
  docs/release/oss-readiness.md.
- Event summary (issue #258, enforced by scripts/ci_checks.py in the
  CI checks job and re-tested offline): pull_request requires
  rust-lint, repository-lint, test, test-platforms, dependencies to
  succeed and EXPECTS kvm/policy-engines/t-model/delivery skipped;
  workflow_dispatch and push additionally require kvm,
  policy-engines and t-model; a push to refs/heads/main also requires
  delivery. Missing, cancelled, failed or unexpectedly skipped
  required results are rejected; the checks job's needs list is
  audited for drift (including t-model) by the same evaluator.
