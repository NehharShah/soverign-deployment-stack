# Adapter authority-inflation conformance suite plan

## Purpose

Issue #43 (area: verification, risk: **critical**): prove that a
deliberately overbroad adapter fails and a conforming bounded adapter
passes, with instrumentation-based detection of the four inflation
classes — unsupported/dropped constraints, hidden NIC/tailnet endpoints,
upstream role broadening and account remapping. INV-001/004/005/011/012/
014. Blockers #42 and #31 are closed.

## Context

`#31` proved gates with real local upstream fixtures; `#35`-`#37` verify
declarations; `#41` compares declared against claimed; `#42` diffs
revisions. This issue adds the **behavior conformance layer**: an
adapter's *observed* behavior (from instrumentation, not its own claims)
is compared against its declaration, so silent constraint drop, undeclared
endpoints, held-role divergence and account swaps become findings.

## Decisions

- **Observations come from instrumentation, never the adapter.** The
  suite consumes `ObservedBehavior` records produced by the probe
  instrumentation (payload counters, connection registers, upstream
  session identifiers). An adapter's self-description is irrelevant to
  the verdict; the harness wires real loopback instrumentation.
- **Four finding classes, honestly labeled:**
  `UnsupportedConstraint` (declared kind the instrumentation marked
  unbounded), `ConstraintDropped` (observed bytes beyond the declared
  bound — the 0-sentinel discipline of `#42` applies; `NonZeroU64` makes
  a real limit unforgeable), `HiddenEndpoint` (any contacted host not
  byte-equal to the declared endpoint host), `UpstreamRoleDiverged`
  (held upstream role differs from the declared one), `AccountRemapped`
  (effective account differs). Role/account divergence is detected
  without guessing the order — "broader-than" classification belongs to
  the `#36` inventory gate (INV-011).
- **A pass is "no inflation observed", nothing more.** An unexercised
  trigger proves nothing; findings are derived only from observed
  violations, and no green vocabulary appears in the report (INV-014).
- **Reused primitives.** The declared side is a real `#19` `Capability`
  plus validated host/scope strings; the observed side is bounded
  instrumentation data. Analysis only; the audit performs no I/O (INV-005).
- **Forge protection:** private fields with a compile-fail gate — no
  hand-built "conforming" report.

## Implementation Plan

1. `src/conformance.rs` (`#![forbid(unsafe_code)]`, no I/O): `Host`
   (bounded DNS-shaped ASCII identifier), `UpstreamScope`
   (role + account), `AdapterDeclaration::declare(Capability, &Host,
   &UpstreamScope)`, `ObservedBehavior::instrumented(...)` (bounds:
   ≤64 endpoints, ≤128-byte identifiers, non-empty), `audit(&declaration,
   &observation) -> ConformanceReport` with `InflationFinding` variants
   (labels, redacted-free), `InflationSummary` counts; compile-fail gate.
2. `tests/issue_043.rs` (real loopback fixtures, the `#31` shape):
   conforming bounded adapter → zero findings; deliberately overbroad
   adapter (really dials a hidden second listener and accepts an
   oversized payload) → all four classes detected; trigger honesty;
   determinism; counts; no green vocabulary in the report types.
3. Wire `tests/issue_043` (justfile, verification.md), evidence, NEXT.
4. Fresh critical-risk review before closure.

## Verification

`cargo test --locked --workspace --test issue_043 -- --nocapture`;
`just check`; `just deps`. Host-only (loopback TCP); counts and
prerequisites recorded in `docs/evidence/043.md`.

## Security Impact

Makes silent adapter overbreadth a detection verdict instead of an
assumption: constraint drop, hidden interfaces, upstream role
broadening and account remapping each produce a machine finding.
VERIFIED at fixture level; production instrumentation adapters UNKNOWN
until their own issues.

## Rollback

Remove `src/conformance.rs`, `tests/issue_043.rs`, evidence, plan,
wiring; no core or state changes.

## Progress

Implemented on `issue-43-adapter-inflation-conformance` (this session):
`src/conformance.rs`, `tests/issue_043.rs` (7 tests after the
fresh-review fixes, real loopback instrumentation on both directions),
evidence, justfile/verification wiring (363/362 tests, 41 doctests).

## Outcome

Fresh critical-risk review completed (MEDIUM F2 representability and
the LOW findings resolved; regression pins added; 7/7 harness, gates
green). Ready for merge at the verified head SHA.
