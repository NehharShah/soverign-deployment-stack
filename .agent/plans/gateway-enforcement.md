# Gateway decision enforcement plan

## Purpose

Issue #25 (M2): authorize identity–operation–resource against a fixed Cedar
policy epoch **before** any simulated external side effect; emit redacted audit
records. INV-001/002/005/008/009/010/014; ADR-0004.

## Context

Dependencies #19–#24 closed: manifest → graph → `CompiledPolicy`, host
`InstanceRegistry`, deployment grants. Transport gateway (#14) already denies
before TCP connect; this issue adds the **trusted-core enforcement seam** in
`sovereign` that those drivers will call later.

## Decisions

- Host-only Rust acceptance (`tests/issue_025.rs`); no KVM prerequisite.
- Side effects are a test `SideEffectJournal` counter, not real DNS/TCP.
- Workload principal for Cedar comes **only** from `InstanceRegistry::authorize`;
  any guest-presented workload hint that disagrees denies (`CrossWorkload`).
- Policy epoch and compiler digest are bound at install; instance
  `policy_digest` must match before evaluation.
- Cedar construction/validation/evaluation errors deny (fail closed).

## Verification

`cargo test --locked --workspace --test issue_025 -- --nocapture`; `just check`;
`just deps`; evidence in `docs/evidence/025.md`.

## Security Impact

Adds fail-closed decision ordering evidence; does not wire transport or live
connectors. No credential or payload data in audit output (INV-013).
