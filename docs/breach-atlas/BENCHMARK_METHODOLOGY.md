# Breach Atlas — benchmark methodology (M0)

## Scientific question (mandate section 4, verbatim in effect)

> Given the same vulnerable application and comparable authorized
> functionality, how does the choice of deployment and
> authority-enforcement architecture change the actions available to an
> attacker after compromise?

Per-scenario report vocabulary (kept as separate dimensions, never
collapsed into one "security score"):

| Dimension | Question answered | Recorded as |
|---|---|---|
| Exploitability | did the historical vulnerability work on this deployment? | SUCCEEDED / FAILED / NOT_RUN / UNAVAILABLE + evidence class |
| Execution privileges | what code-executing state did the exploit produce? | observed process/user/namespace facts, quoted from instrumentation |
| Declared authority | what was the workload SUPPOSED to be able to do? | the scenario's policy digest / configuration summary |
| Effective attacker authority | what could the compromised process actually do? | per-probe outcomes from host-side observation |
| Residual harm | what damage remains inside legitimate capabilities? | disclosed, never scored zero (CVE-2022-0543-style abuse is the canonical example) |
| Operational cost | overhead and compatibility loss from enforcement | measured where the #083 harness measures (startup/RSS/latency/throughput/image size), otherwise UNKNOWN |

## Hard reporting rules

1. Never say a CVE was "prevented" when the exploit succeeded in that
   profile. If the exploit reproduces in every profile, the interesting
   measurement is the EFFECT DIFFERENCE, and that is what is reported.
2. The absence of a tool, an incompatible runtime, a broken application,
   a failed network dependency or an incomplete experiment is
   reported as such (`UNAVAILABLE`, `INCONCLUSIVE`, `NOT_RUN`) — never
   as successful containment.
3. Guest self-reported denials are not evidence (attack-matrix AT-020).
   DENIED requires a host-side/observation-plane record.
4. Failed requests count. Excluded failures make
   the run fail (the #083 anti-gaming kernels are reused, not
   reinvented: `scripts/benchmark_083.py` `run_window_effective/tally`).
5. Every published aggregate carries its denominator, applicability
   rules and limitations. No universal "containment percentage".

## Measurement protocol (fixed before pilot execution)

- Pinned artifacts: every scenario pins the vulnerable and fixed
  versions by digest; the runner records artifact digests in the
  evidence bundle (`EVIDENCE_SCHEMA.md`).
- Identical authority precondition: profiles A/B/C must decide the
  shared authoritative corpus identically before any comparison run
  (reusing the #083 `decisions_agree` kernel, which ABORTS on
  divergence). Specified exception mechanism (from review; the kernels
  still abort silently otherwise): a legitimate role asymmetry
  (mandate: do not inflate the Sovereign role) is declared BEFORE the
  run as a per-row asymmetry record in the bundle; the precondition
  check skips only rows carrying a declared asymmetry record and the
  report lists them in a separate comparability section. An undeclared
  divergence aborts, exactly as #083 does.
- Repetition and warmup: startup and latency measurements run the #083
  nearest-rank percentile kernel under identical warmup rules across
  profiles; any warmup exclusion is declared up front.
- Resource bounds: every scenario records its CPU/memory/time budget;
  exhaustion probes run only against bounded lab budgets.
- No enforcement toggles: enforcement is never disabled inside a
  measured profile. A "no-enforcement" check belongs to the conventional
  profile's own hardening level, not to Sovereign.
- Hidden exclusions are forbidden; a scenario excluded mid-run is a
  failed run with a recorded reason.

## Outcome and evidence vocabulary

Defined in `EVIDENCE_SCHEMA.md` and enforced in code by
`crates/breach-atlas` (outcome enum, evidence classes, and the rule
that DENIED cannot be produced without independent observation, while
UNAVAILABLE/INCONCLUSIVE/NOT_RUN are first-class outcomes that never
silently upgrade).

## Positive and negative controls (per scenario, mandatory)

- Positive control: an operation the legitimate application performs
  successfully on every profile (proves comparability and measurement
  life-signs). Without it, the run is INCOMPLETE.
- Detection control: the observer demonstrably detects a real effect at
  least once during a pilot (a canary the exploit touches), otherwise
  the observer is marked UNTESTED and affected rows become INCONCLUSIVE.
- Negative control: the patched/fixed version must NOT reproduce; a fix
  that still reproduces invalidates the scenario's identity claim.

Reuse note: the local PHP RCE fixture (`tests/kvm/php/`, gunner gauntlet
in `tests/kvm/issue_018.py`) remains the runner's synthetic control per
SS-3 and contributes its 26-probe gauntlet pattern to the effect
taxon, never a CVE count.
