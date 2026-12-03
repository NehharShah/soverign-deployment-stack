# Benchmark containment vs the composition baseline plan

## Purpose

Issue #84 / work item **083**: a reproducible security/performance
benchmark harness measuring startup, RSS, latency percentiles,
throughput and image size on named hardware, comparing the sovereign
path against an EXISTING-TOOLS composition baseline under IDENTICAL
authority. INV-004/011/012/014/015. Blockers #62/#66 closed.

## Decisions

- scripts/benchmark_083.py: the harness — the identical-authority
  decision-corpus precondition (a composition that does not decide
  like the sovereign path is refused as a baseline), the anti-gaming
  kernels (enforcement enabled or nothing reports; excluded failures
  forbidden; missing metric rows => INCOMPLETE exit 1), the
  nearest-rank percentile kernel, and the honest hardware gate (the
  full leg FAILS with named prerequisites, never skips; every run
  invalidates the previous report). The self-check (10 tests) runs
  anywhere; the full measurement composition is DECLARED wiring for
  the KVM milestone round — NO number is claimed without hardware.
- tests/research/test_benchmark_083.py: discovery corpus (Linux CI).
- tests/issue_083.rs: Rust pins over the discipline, the catalog and
  the wiring (including no-fabricated-numbers-on-this-host guards).
- justfile: `just benchmark` runs the harness (replacing the
  unavailable stub).

## Verification

Host-runnable: self-check + discovery corpus + Rust pins +
integration count; `just check`; `just deps`. Hardware results:
UNKNOWN (record honestly).
