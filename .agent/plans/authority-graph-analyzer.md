# Bounded authority-graph analyzer plan

## Purpose

Issue #38 (M4 — verification; risk: high, phase: 4): add the **static
bounded authority-graph analyzer** — a conservative account of attacker
permissions over the declared authority graph, including unknown
constraints and permitted data channels, where cycles/unbounded
conditions/unknown adapters return UNKNOWN rather than an
under-approximation (INV-001/004/005/011/012/014; ADR-0001, ADR-0004).

## Context

Dependencies #22, #34 and #37 closed. The analyzer consumes the #22
canonical `AuthorityGraph` and produces an attacker-reachability account
operator-facing consumers can cite: the supported resource/operation
envelope plus the residual channels the connector model does not close
(ingress, response/store channels, and connector-unmodeled adapters).
SAAS #37 taught the honesty discipline: UNKNOWN-on-missing-analysis,
never "denied from a label".

## Decisions

- **Conservative by construction (INV-011).** The analyzer
  over-approximates attacker permissions: an edge is "attacker-useful"
  when its operation mutates/retains state or reads data the attacker
  wants; effects provably absent from the graph are labeled absent with
  provenance `declared-graph`; anything the model cannot decide —
  dependency cycles between capabilities, unbounded constraints
  (missing/infinite byte bounds), adapters outside the modeled set —
  yields `Unknown` entries, never a narrower claim (fail-open to UNKNOWN,
  fail-closed to authority: analysis only, no runtime authority).
- **Envelope + residual channels:** the analyzer emits
  (a) the supported envelope (workload, per-edge operations and
  resources), (b) residual channels that exist regardless of the graph
  (bounded response/store bandwidths declared via constraints; ingress
  channel; unknown adapters), and (c) UNKNOWN entries enumerated with
  machine-readable reasons (`cycle`, `unbounded-constraint`,
  `unknown-adapter`).
- **Cycle detection:** capability edges reference only exact
  (operation, resource) pairs, so a "cycle" in this model is a
  self/nested reference via adapter names — the analyzer treats any
  adapter dependency it cannot statically resolve as `unknown-adapter`
  (UNKNOWN), and a declared edge whose constraints reference another
  declared edge's resource without a resolvable order position as a
  cycle (UNKNOWN). Constants only; no speculative dependency parser.
- **Adapter set:** the modeled connectors are the M3 set — HTTP
  connector (#26), secret provider (#28), signing adapter (#32/\#33 S3,
  \#35 Postgres) — anything else is `unknown-adapter`.

## Implementation Plan

1. `src/analyzer.rs` (`#![forbid(unsafe_code)]`, no I/O, no new deps):
   `AnalyzerConfig` (adapter registry: modeled names + `unknown` count),
   `analyze(graph, config) -> AnalyzerReport` with `entries`
   (per-edge classification: attacker-useful channel with bounded/
   unbounded constraint verdicts), `residual_channels`, `unknowns`
   (reason-tagged), `supported_envelope` summary, redacted Display; and
   `is_conservative()` property pin (every unknown is enumerated, none
   dropped).
2. `tests/issue_038.rs`: group → single manifest → analyzer: bounded HTTP
   read edge (envelope + bounded response residual), unbounded edge
   (`unbounded-constraint` UNKNOWN), unknown adapter edge, cycle shape,
   multi-edge dedup, empty-graph report, redaction, conservatism pin.
3. Wire `tests/issue_038` (justfile, verification.md), evidence, NEXT.
4. Fresh high-risk review before closure.

## Verification

`cargo test --locked --workspace --test issue_038 -- --nocapture`;
`just check`; `just deps`. Host-only; no KVM; counts/prerequisites in
`docs/evidence/038.md`.

## Security Impact

Analysis-only module — it grants nothing. Conservative-by-construction
account closes the operator-visibility gap between the declared graph and
the residual channels. Honest status: classification semantics VERIFIED
at the fixture level; adapter enforcement remains per-connector (their
own issues); live-system reachability UNKNOWN.

## Rollback

Remove `src/analyzer.rs`, `tests/issue_038.rs`, evidence, plan, wiring;
no core or state changes.

## Progress

Implemented on `issue-38-authority-graph-analyzer` (this session):
`src/analyzer.rs`, `tests/issue_038.rs` (8 tests), NEXT.md, justfile/
verification wiring (305/304 tests, 34 compile-fail doctests).

## Outcome

Pending closure: adversarial self-review done (8/8 harness green).
Fresh high-risk review required before merge.
