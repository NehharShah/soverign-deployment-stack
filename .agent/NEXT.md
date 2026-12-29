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
- Remaining backlog: #213 (M3) CLOSED 2026-12-25 at P6 merge (PR #329 →
  7e07b2f): P4/P5/P6/P7 bundles EXECUTED with patched controls; the
  residual M3 tail (P8 ImageTragick decision, P9 ImageMagick
  CVE-2022-44268, P10 libssh CVE-2018-10933, ten-bundle index) is
  enumerated in docs/evidence/213.md and the plan. Live backlog 2026-12-26:
  #290-#296 (the P0/P1 customer cluster). #290 CLOSED (PR #336 -> 9a97f25, post-merge main green incl KVM+delivery).
  ACTIVE: #291 (live enterprise identity + brokered credential
  integrations) - multi-tranche: tranche 1 merged (PR #337 ->
  f36c071, real RS256/JWKS oidc_verify layer feeding the unchanged
  #070 gate), tranche 2 merged (PR #339 -> 6e55f1e, identity-config
  digests bound into the grant/deploy path, named
  IdentityDigestMismatch/IdentityTrustMismatch classes, evidence
  record_lines carry identity-config). Tranche 3 (branch
  issue-291-tranche3-live-broker): the live Vault limb - pinned
  disposable Vault dev server driving the EXISTING VaultLeaseBroker
  wire frames via a broker adapter on the KVM dispatch lane
  (docs/evidence/291.md documents the plan + conformance matrix).
  Tranche 3 CLOSED 2026-12-26: PR #340 squash-merged at bb37a19 -
  the live Vault limb is OBSERVED on the CI lane (dispatch run
  51995416003; real disposable Vault 1.16.3 + PostgreSQL engine; all
  5 live tests green; fresh cold review SHIP 0 CRITICAL/0 HIGH with
  the expiry pre-dispatch gate + custody-language resolutions in).
  Tranche 4 CLOSED 2026-12-27: PR #341 squash-merged at cad2b11 -
  the SPIRE limb is OBSERVED on the CI lane (real digest-pinned
  SPIRE 1.9.6; both live limbs 5/5 on run 52040755431 at 2e6d0f5;
  fresh cold review SHIP with the digest-equality precision and test
  freshness HIGHs resolved). The AWS disposition is recorded
  UNKNOWN/UNVERIFIED LIVE per the issue's own authorization
  boundary. ISSUE #291 CLOSED - acceptance statement in
  docs/evidence/291.md. NEXT ascending: #292-#296 (P0/P1 cluster).
- ACTIVE: #292 (runnable customer-owned cloud and self-hosted reference
  deployment) on branch issue-292-reference-deployment (pushed at
  83e0f2c; local lane branch issue-292-lane). Closed 2026-12-27: the
  offline IaC limb (4 tests) AND the local-lane runtime limb (3 more
  tests: deploy/update/rollback over the #290 NodeDeployGate with the
  #291 identity fields, loss-of-registry/IdP/control-path/telemetry
  injections, the self-hosted no-proprietary-control-plane leg) -
  7/7 green, clippy clean, docs/evidence/292.md with the cost/teardown/
  trust-boundary disclosures and the honest live-integration manifest.
  Cloud reconciliation legs remain UNKNOWN/UNVERIFIED LIVE per the
  issue's own authorization boundary. Remaining: PR review + merge;
  then ascending #293-#296.
- Completed 2026-12-27: issue #292 CLOSED (PR #343 squash-merged at
  ac94fd9, verified head e883766; 1 CI repair attempt - Markdown lint
  MD018/MD001/MD012). Fresh cold review verdict SHIP: 0 CRITICAL/0
  HIGH, 1 MEDIUM (the drift limb's apply-gate overstatement) and 3 LOWs
  - all resolved in the merge commit (drift renamed and made honest
  both ways, non-consuming-approval comment fixed, telemetry
  no-collector wording corrected, work-item-A label moved to DECLARED
  in the INV-014 vocabulary). PR CI ALL GREEN at e883766; post-merge
  main CI run 52062034065 ALL GREEN incl. Firecracker KVM, Cedar
  versus OPA, TLA+, macOS/Windows and delivery. Remote branch deleted;
  local branch left in the 2026-12-26 worktree. Live backlog:
  #293-#296. NEXT: #293 (multi-node grant ownership and effect-budget
  accounting).
- ACTIVE: #293 on branch issue-293-multi-node-grant-ownership: the
  ADR-0007 (fenced single-writer transfer, no consensus service), the
  bounded TLA+ GrantOwnership module (strong: all invariants; weak:
  the 3-step double-spend counterexample) with the TLC runner
  extended to four models, the offline exhaustive mirror
  (tests/research/test_grant_ownership_model.py, 5/5 - the mirror
  caught two real model defects at bring-up: heal/transfer
  resurrection of revoked grants), evidence 293.md. The Rust prototype
  is deliberately withheld and cross-node reuse stays DENIED. Cloud /
  model-run legs: TLC OBSERVED in CI t-model; local mirror OBSERVED.
  Reviewed: fresh cold review returned DO-NOT-SHIP (1 CRITICAL cfg/
  module mismatch that PR CI cannot see since t-model skips PRs, 1
  HIGH wrong constant in the weakened cfg, 1 MEDIUM depth truncation,
  2 LOWs) - ALL resolved in 40b5091 which is the verified head. #293
  CLOSED 2026-12-27: PR #345 squash-merged at 0ea4841. Post-merge
  main CI run 52070614699 ALL GREEN incl. the TLC leg running both
  GrantOwnership variants (strong invariants hold;
  BudgetBounds counterexample regenerated) + delivery + KVM +
  Cedar/OPA + cross-platform. The 58a43f3 transient main failure
  (macOS test-platforms abandoned -> delivery cascade-skip) is
  recorded as infrastructure; superseded by the green 0ea4841 run.
  Branch deleted. Live backlog: #294-#296. NEXT: #294.
- #294 (policy revisions, revocation and safe rollback) PROCESSED
  2026-12-27: branch issue-294-policy-revision-lifecycle, evidence
  docs/evidence/294.md + plan, src/policy_revision.rs (approve
  records counts AT the approval, activation uses recorded counts,
  widening review boundary, adapter forward-or-equal by name, rollback
  is a normal activation; InFlightToken fence horizon measured in
  docs/enterprise/policy-revision-runbook.md). Cold review returned
  DO-NOT-SHIP (forgeable caller-supplied counts widened the gate) -
  counts moved into approve(); plus cross-NAME adapter exchange and
  fence-vs-lease tick-14 assertion - ALL resolved at verified head
  97e8cb5. PR #348 squash-merged at 61f4dbc with --match-head-commit.
  1 CI repair (stale counts_v2 binding after the API change).
  Post-merge main run 52079448234 failed attempt 1 on infrastructure
  (macos-15 test-platforms CANCELLED cascading CI checks/delivery
  skip) and was rerun: attempt 2 completed SUCCESS for the same head
  - the run is green and the transient is recorded as infrastructure.
  Branch deleted after merged + verification.
- #295 (verifiable telemetry evidence plane) PROCESSED 2026-12-27:
  branch issue-295-telemetry-evidence, evidence docs/evidence/295.md,
  docs/enterprise/telemetry-evidence.md, src/evidence_envelope.rs
  (versioned closed-field envelope, run-scope correlation, integrity
  anchor over ALL 15 fields including destination, tamper-evidence-
  not-authenticity honesty, FailClosed/DropAccounted export policy,
  standalone offline verifier). Cold review HIGH (destination outside
  the integrity anchor) + MEDIUMs/LOWs resolved at verified head
  01a4faf; PR #349 squash-merged at 4bcf4fb with --match-head-commit.
  Post-merge main run 52085850167 attempt 1 failed on infrastructure
  (same macos-15 cancellation cascade the evaluator correctly refuses);
  a rerun was requested and branch deletion was deferred until the
  rerun converts green (the recorded lesson from the #293 close-out
  flow: never delete a branch before merged state and verification are
  confirmed).
- #295 verification (final): rerun attempt 2 of main run 52085850167
  again hit the same macos-15 infrastructure cancellation; attempt 3
  completed SUCCESS. The identical #295 tree was additionally covered
  by the green full-matrix run 52100049446 at the close-out head
  4eadd9f3 (which contains #295's code plus a journal-only commit).
  Branch issue-295-telemetry-evidence deleted after verification.
- #296 (capability-scoped model inference and MCP access for an
  isolated agent) CLOSED 2026-12-27: PR #350 squash-merged at
  9512942c. Rule: no new adapter (per the issue's own allowance) —
  src/agent_broker.rs composes the existing exact-match connector specs
  with the grant budget; host-only tool catalog, fixed gate order
  (catalog -> reflection -> admission -> reserve), replayed tokens
  REFUSED (DuplicateOperationToken) after a cold-review HIGH showed
  Retry-as-reserve meant free dispatches, settle-on-commit-only
  SettleFailed for occurred-but-uncharged exchanges, structurally
  opaque OutputPayload authority fence, real loopback fixture lane.
  Evidence docs/evidence/296.md + plan; no external model/provider
  call made or required (declared costs PROVEN, upstream retention
  and actual billing UNKNOWN/UNVERIFIED LIVE, separately authorized
  lane documented). Cold review round 1: DO-NOT-SHIP (missing lib.rs
  module registration - CI caught it - plus replay HIGH and test
  HIGH); round 2 after two fix commits: READY with one MEDIUM (lost
  UNKNOWN/UNVERIFIED-LIVE ladder row) and 2 LOWs - all three
  addressed in the verified head 1ec4622. Two infra transients on the
  PR (macos-15 cancellations) superseded by green runs. Post-merge
  main CI 52110612575 at 9512942c ALL GREEN including delivery.
- Live backlog: EMPTY as of 2026-12-27 - all enumerated issues
  #290-#296 processed and closed; branch hygiene done (no 294/295/296
  debris). No open GitHub issues remain; NEXT has no ascending issue
  pointer.
- History: 2026-12-20: P5 (CVE-2014-6271)
- History: 2026-12-20: P5 (CVE-2014-6271)
  EXECUTED on run 50608837239 (re-bundle after fresh review; 0 CRITICAL,
  1 HIGH + 1 MEDIUM resolved), bundle runs/issue213-report.json sha256
  d321047d…; docs/evidence/213.md; 2026-12-21: P7 (CVE-2019-10149)
  EXECUTED (PR #326 → 1574eaa) and P4 (CVE-2014-0160) EXECUTED via the
  compiled in-guest client (PR #327 → 2417369); the P4 bundle f61e8806…
  superseded d321047d…. P6 (CVE-2017-7494) EXECUTED after the jessie
  re-pin (2:4.2.14+dfsg vs +deb8u6 DSA-3860-1, byte-gated pair) and the
  ~130-run bring-up; merged 2026-12-25.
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
