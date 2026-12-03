# sovereign learn: observed candidate report plan

## Purpose

Issue #60 (area: cli, risk: high, phase 4): observe development
usage — supported development operations recorded as OBSERVED
candidate authority WITH provenance; malicious observation and
unseen paths can never become automatic permission nor claim
completeness. INV-014/015. Blocker #56 closed.

## Decisions

- `src/learn.rs`: `UsageObservation` records ONE observed development
  operation (workload, operation path + verb, a bounded note) and the
  `ObservationLog` accumulates them keyed by (workload, path); the
  report emits OBSERVED candidate authority rows only.
- **Provenance travels with each observation**: each record names its
  provenance (workload, session, ordinal, ns-adjacent evidence links
  as bounded strings). An observation WITHOUT provenance refuses.
- **Candidates never authorize.** The report's status is OBSERVED per
  row; the coverage label states that observation is neither
  completeness nor permission — the candidate set is a DRAFT for a
  human-authored policy, never an automatic grant (INV-014). The type
  system keeps every candidate row data-only: no surface into the
  grant layer exists.
- **Unseen paths.** Only paths OBSERVED via the record path appear;
  the report never interpolates, generalizes or bullk fills other
  verbs/paths. Wildcards in observed paths refuse (a wildcard is a
  generalization, not an observation).
- **Malicious observations cannot forge the report.** Records
  validate like #56's surface contract: bounded printable fields, no
  record-line prefixes, no "verified"/"granted" vocabulary riding
  values; the total log is bounded.
- CLI `sovereign learn` prints an honest OBSERVED summary (explicit
  observation only, no production claim).

## Verification

`cargo test --locked --workspace --test issue_060 -- --nocapture`;
`just check`; `just deps`. Host-only.

## Security Impact

Dev usage observability WITHOUT permission inflation: the report is
evidence of observed development operations with provenance,
classified OBSERVED end to end; nothing grants production authority.

## Rollback

Remove `src/learn.rs`, CLI wiring, tests, evidence, plan.
