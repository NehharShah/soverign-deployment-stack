# ExecPlan — Issue #210 (M1, Gate 2): P1 across profiles A/B/C

## Purpose

Close Gate 2 for scenario P1 (CVE-2012-1823, work item **210**): the same
vulnerable php-cgi 5.4.1 application with the same logical business authority
measured under profile A (conventional), profile B (existing-tools secure
composition) and profile C (Sovereign), with the exploit + effect probes run in
every applicable profile. Explicitly closes the #083 precedent gap:
`docs/evidence/083.md` records profile B as DECLARED wiring only — the
composition baseline has NEVER been measured (numbers UNKNOWN). This issue
either measures it, or records the honest per-profile blocker and Gate 2 stays
open.

## Context

- GitHub issue #210; internal work item 210; branch `issue-210-gate2-profiles`.
- Depends on #209 (Gate 1, closed): `tests/kvm/issue_209.py` +
  `scripts/kvm/build_php_cgi.py` + the guest-image scenario-runtime + the
  bridge-fixture CGI control ops (`cgi-on <path>` / `cgi-off`).
- Binding docs: `docs/breach-atlas/BASELINE_COMPARISON.md` (profiles, per-profile
  mandatory fields, fairness rules 1-5), `docs/breach-atlas/BENCHMARK_METHODOLOGY.md`
  (identical-authority precondition + declared-asymmetry mechanism, no-enforcement
  toggles, controls), `docs/breach-atlas/EVIDENCE_SCHEMA.md`, `EXECUTION_ROADMAP.md`
  Gate 2, `docs/evidence/083.md`.
- Kernels reused VERBATIM from `scripts/benchmark_083.py`:
  `decisions_agree`, `run_window_effective/tally`, `nearest_rank_percentile`.
- Invariants: INV-011, INV-012, INV-014, INV-015. ADRs: ADR-0006 (decision
  corpus), the Breach-Atlas M0 ADR set.

## Decisions

- D1: profile-B design is WRITTEN (docs/breach-atlas/PROFILE_B_P1.md) and
  independently reviewed against the fairness rules BEFORE any comparison run;
  a strawman/silently-weakened B is a named failure.
- D2: the runners extend the #083 kernels, never weaken or fork them; the
  identical-authority precondition gains ONLY the BENCHMARK_METHODOLOGY
  per-row declared-asymmetry mechanism — an undeclared divergence aborts.
- D3: a profile whose reference app does not run is NOT_RUN/UNAVAILABLE; other
  profiles' legs never extrapolate it; every aggregate carries denominators.
- D4: effect probes are identical per profile (same transactions, same
  observer = host-side: ingress replies, control-channel sentinel, VM-config
  comparisons; guest self-reports never evidence — AT-020).
- D5: timed runs with a divergent identical-authority precondition abort
  (reuse #083 kernel self-check analog).

## Implementation Plan

1. PROFILE_B_P1.md written + fresh review (hardware-independent).
2. `scripts/benchmark_210.py`: the comparison harness — kernel imports, the
   asymmetry-aware precondition wrapper, effect-probe ledger, bundle emitters,
   host-independent self-check; `tests/research/test_benchmark_210.py`.
3. Profile A fixture (conventional: bare php-cgi on the same KVM fixture host)
   and profile B fixture (namespace + non-root + read-only rootfs +
   runconv-withfirewall-style allow-list): KVM dispatch legs.
4. Dispatch C-leg = issue-209 suite artifact path + effect probes.
5. Comparison table with denominators; `docs/evidence/210.md`; update
   `docs/evidence/083.md` status.

## Verification

- `python3 scripts/benchmark_083.py --self-check` (unchanged, must stay green).
- `python3 scripts/benchmark_210.py --self-check` (new, 12+ tests).
- `just check && just deps` locally green; hosted-KVM dispatch artifacts for
  the A/B/C effect legs.

## Security Impact

No runtime authority changes. The comparison may validly conclude "existing
tools compose an equivalent boundary at lower cost" — that is a publishable
result, not a failure. No enforcement toggle may exist inside any measured
profile. Evidence vocabulary stays split (VERIFIED/OBSERVED/DECLARED/UNKNOWN).

## Rollback

Fixture/test-only branch; no persistent state, no authority changes. Rollback =
delete the branch + revert the PR.

## Progress / Discoveries / Outcome

Updated as evidence arrives (see docs/evidence/210.md).
