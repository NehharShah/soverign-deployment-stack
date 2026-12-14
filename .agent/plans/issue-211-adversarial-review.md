# ExecPlan — issue #211 (M1 independent adversarial review)

## Purpose

Seven-lens independent adversarial review of the #209/#209 evidence
bundles and the #210 Gate-2 comparison legs, recorded in
`docs/breach-atlas/ADVERSARIAL_REVIEW.md` (M1 section). Invariants
INV-013 (honest, scoped evidence), INV-014 (no unsupported claims).
No code changes implied; doc fixes only where findings require them.

## Context

- Gate-1 bundle: CI run 48815166703, KVM job, head 9668831,
  `issue209-report.json` (vulnerable=true, control=true, 4 records).
- Gate-2 bundle: same dispatch, `issue210-report.json`
  (profiles A/B/C, probes, latency rows, precondition block).
- Related docs: BENCHMARK_METHODOLOGY.md, BASELINE_COMPARISON.md,
  P1_PROFILE_B_DESIGN.md, PUBLICATION_POLICY.md, EXECUTION_ROADMAP.md,
  evidence-schema crate.
- Threat model assumes fully compromised guest (THREAT_MODEL.md).

## Progress

- [x] Inputs retrieved from run 48815166703 artifact
      `kvm-issues-010-018-062-9668831…` + step logs.
- [x] Three fresh reviewer agents ran (isolation at group level,
      lenses 1–2 / 3–4 / 5–7; disclosed exactly in the record).
- [x] Findings consolidated (2 CRITICAL, 6 HIGH, 6 MEDIUM, 2 LOW),
      cross-verified; one R-γ claim refuted and dropped.
- [x] PUBLICATION_POLICY refusal executed and recorded.
- [x] M1 section written; fixes applied (runs/ bundles committed,
      demo-live.yml removed, roadmap/policy refreshed).

## Decisions

- Review record basis is the executed bundles of the exact candidate
  commit 9668831, retained RAW under docs/breach-atlas/runs/ (never
  edited in place); every known falsehood is dispositioned in the
  review record, not patched into the evidence.
- HIGH findings against the executed Gate-2 bundle are resolved by
  REFUSAL (no favorable claim derived) plus binding re-run conditions;
  M-finding identities in ADVERSARIAL_REVIEW.md are the canonical
  references (M1-F1…F15).
- demo-live.yml removed in this review (finding M1-F6): it was the
  one executable lane publishing live RCE recipes the policy forbids,
  and M0's "FIXED" had reworded docs only.

## Discoveries

- The Gate-2 precondition fed probe-keyed dicts to the #083
  decisions_agree corpus — all 30 rows "did not decide" regardless of
  behavior — and the promised ABORT never existed in code.
- Profile B's app never started (rc=1 every exec) while the bundle
  reported DENIED rows and successful=2 (vacuous-denial mechanism:
  zero hits + non-negative drop delta).
- A and B ran different php-cgi binaries (per-build nondeterminism)
  from the same source digest; the "same binary" claim is false.
- A's exploit path demonstrably executed (scratch_escape SUCCEEDED)
  while the same bundle's exploit row says FAILED — assertion bug,
  not deployment behavior.


## Implementation Plan

1. Wait for reviewer results; merge duplicates; assign severities.
2. Apply doc fixes where within scope; otherwise record as named M2
   work (no weakening of tests/CI).
3. Write the M1 review section with per-lens coverage statements,
   verbatim negative results, and the PUBLICATION_POLICY refusal
   record (a favorable Gate-2 headline is NOT publishable today).
4. Evidence: this record + docs/breach-atlas/ADVERSARIAL_REVIEW.md
   M1 section (issue's stated evidence path).

## Verification

- Review record itself; no code changes implied.
- `just check` / `just deps` re-run for repo-wide green before PR.

## Security Impact

Documentation only; reduces overclaim risk. No runtime authority
change.

## Rollback

Git revert of the doc commit; no persistent-state or authority
effects.

## Outcome

Delivered on branch issue-211-reviews: M1 review record (two CRITICAL,
six HIGH, six MEDIUM, two LOW findings; every finding dispositioned;
verbatim negative results and the PUBLICATION_POLICY refusal
recorded), raw executed bundles under docs/breach-atlas/runs/ with
digests and errata rule, demo-live workflow removed, roadmap and
policy corrected. Gate 2 recorded NOT PASSED with binding re-run
conditions; no favorable comparison claim survives.
