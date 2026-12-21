# Scoped status/logs/destroy lifecycle interface plan

## Purpose

Issue #59 (area: cli, risk: high, phase 4): operators inspect the
exact instance/generation, destroy ONLY the selected deployment, and
read redacted logs — without cross-workload access or credential
disclosure. Cross-tenant identifier confusion, ANSI log injection and
stale destroy targets must not broaden access. INV-014/015 (plus
001/005 by composition). Blockers #58/#48 closed.

## Decisions

- `src/lifecycle.rs`: a `Lifecycle` registry of `InstanceCard`s keyed
  by exact (workload, instance id), each carrying its generation, a
  terminal state and the credential references the record must never
  echo.
- **Scoped queries**: every operator query names its requester; a
  requester that is not the record's own workload lands in the same
  `UnknownInstance` class as a missing id — no cross-tenant identifier
  confusion can leak existence OR content.
- **Redacted logs**: storage accepts bounded raw lines (bounded count
  and length); rendering strips ANSI escapes and all control bytes,
  and replaces every registered credential reference with a redaction
  marker — log output cannot carry credentials or terminal-escape
  injection.
- **Exact destroy**: a destroy targets one (workload, instance) pair
  and its returned card; an already-destroyed target refuses
  (`StaleDestroyTarget`), a foreign or missing one lands in
  `UnknownInstance`. Destroying removes the live reservation from the
  view; records/state remain audit-visible (INV-014 honest states:
  Running vs Destroyed, never a misleading boolean).
- CLI unchanged: library-level lifecycle layer the commands consume.

## Verification

`cargo test --locked --workspace --test issue_059 -- --nocapture`;
`just check`; `just deps`. Host-only.

## Security Impact

Lifecycle visibility without cross-tenancy or credential pathways.
ENFORCED at the registry; runtime surfaces stay upstream.

## Rollback

Remove `src/lifecycle.rs`, tests, evidence, plan.
