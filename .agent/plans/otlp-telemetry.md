# OTLP bounded redacted telemetry plan

## Purpose

Issue #66 / work item **065**: operators get authorization/lifecycle/
connector evidence without observability becoming a credential or
data-exfiltration path. Bounded redacted signals to a CONFIGURED
collector; secret/payload leakage, guest exporter redirect,
unbounded cardinality and unsafe sink-failure fallback all reject.
INV-001/005/014. Blockers #25/#9 closed.

## Decisions

- `src/telemetry.rs`: `CollectorEndpoint` (the one configured sink),
  `SignalKind` (Authorization/Lifecycle/Connector — the fixed
  vocabulary), `TelemetrySignal` (kind + bounded redacted attributes
  + a monotonic ordinal), `TelemetryBuffer` (bounded FIFO with
  backpressure-refusal semantics) and `ExportReport`.
- **Fixed, bounded signal vocabulary**: the three kinds + a bounded
  attribute surface with an allow-listed attribute-name set and
  value validators (printable, bounded, redaction-targeted); free
  payload bodies refuse.
- **Redaction enforced at emit**: every attribute value runs the
  #56-style surface contract; credential-shaped sources (secret
  references of ANY scheme, literal-looking keys) refuse rather than
  redact — nothing sensitive ever enters the buffer.
- **No guest redirect**: exports flow ONLY to the configured
  collector endpoint; there is no per-request destination (guest
  exporter redirect has no surface; compile-fail gate on forging the
  endpoint).
- **Bounded cardinality**: attribute-value participating counts are
  bounded per kind (fixed vocabulary + dimension caps); a signal
  exceeding its dimension budget refuses rather than exploding the
  cardinality.
- **Sink failure = backpressure, never unsafe fallback**: a full
  buffer refuses (`BackpressureRefused`) — no direct-network
  fallback surface exists (per the integrations P0 row); failed
  exports count and report; drops are named, never silent.
- Honest DECLARED export records; INV-015 (OTLP shape consumed as
  config, no vendor SDK).

## Verification

`cargo test --locked --workspace --test issue_065 -- --nocapture`;
`just check`; `just deps`. Host-only.

## Security Impact

Observability without exfiltration: fixed vocabulary, bounded
cardinality, enforced redaction at the emit boundary, one configured
sink, named drop/backpressure classes.

## Rollback

Remove `src/telemetry.rs`, tests, evidence, plan.
