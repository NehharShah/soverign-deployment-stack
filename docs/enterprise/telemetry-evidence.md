# Telemetry and security-evidence retention (operator guide)

Authenticity note: the envelope's integrity anchor is UNKEYED
tamper-evidence over the closed field set. A holder of one sample
envelope can forge a fully conforming one with a recomputed anchor; it
is NOT an authenticity guarantee. Keyed signatures over envelopes are
future work.

Companion to `src/telemetry.rs` (the bounded OTLP-shaped OPERATIONAL
channel) and `src/evidence_envelope.rs` (the independently retained
SECURITY-evidence plane - issue #295). The two are separate surfaces:
they never share a queue, and by type a metric signal can never verify
as evidence while an evidence envelope can never ride the metric path.

## What is logged (the closed envelope field set)

Envelope schema version 1: `envelope_version`, opaque run correlation
digest (sha256 over admission-internal committed values - never request
content), `kind` (authorization | lifecycle | connector), `workload`
(the verified principal), origin scoping from trusted runtime context
(the approved account), `node` (the node that verified the admission),
the committed admission nonce, the digest-pinned `artifact`, the
identity-config digest (issue #291), `decision` (ALLOW | DENY only),
`reason` (a bounded class, not a message), `scope`, honest `status` (the
INV-014 vocabulary: enforced/observed/... - never a free label),
bounded `outcome`, the bound collector `destination`, and an
`integrity` digest over the closed field set (destination included).
The anchor is UNKEYED tamper-evidence, not authenticity. NOTHING else: no payload,
no headers, no free text, no credential-shaped field anywhere
(refused at construction and re-verified at the sink).

## What is NOT logged

Request/response payloads and bodies; credential or lease values (the
emit boundary refuses `scheme://` and colon-shaped forms - refusal,
never redaction); guest-supplied identifiers (correlation derives
ONLY from trusted runtime context - the node's verified admission
record); any field programmable at runtime beyond the closed set
(deserialization refuses unknown fields, so the set truly is closed).

## Retention and access

The envelope plan retains the SERIALIZED json envelopes under ONE bound
customer collector destination per ledger; records are append-only and
accepted only for the bound destination (a record named for another
destination is refused, never rerouted). Retention length, storage
encryption-at-rest and access control are CUSTOMER choices: the collector
is a type, not a service - the sample envelopes below are consumable in
any pipeline (including no pipeline: the offline verifier needs
no central observability service at all).

## Export-failure policy (explicit, never silent)

`FailClosed` (default): an unflushed gap at finalize is a NAMED error -
missing evidence can never be treated as success. `DropAccounted`:
drops carry named counters (`dropped`, `rejected`) exposed in the
operator views below. In neither policy does export failure create a
direct-network fallback or a second destination: the collector is bound
once at construction and no per-call destination exists.

## Operator views

- `denials_by_reason()`: denial frequency by named reason class.
- `rejected_count()` / `dropped()`: sink rejections and queue drops.
- `correlated_runs()`: distinct opaque run digests (correlation
  coverage, NOT a delivery claim).
- The offline verifier command in `docs/evidence/295.md` verifies
  schema, integrity anchors, digest shapes and the assurance
  vocabulary, printing a per-envelope `verified:` line.

## A stable sample envelope (consumable standalone)

```json
{"envelope_version":1,"run":"<64 hex>","kind":"authorization",
 "workload":"workload-295","origin":"customer-account-295",
 "node":"node-295","nonce":"<committed nonce>","artifact":"sha256:<71 char>",
 "identity":"<64 hex>","decision":"ALLOW","reason":"node-admission-approved-grant",
 "scope":"node-admission-authorization","status":"observed",
 "outcome":"admitted-against-approval","destination":"collector.customer.internal",
 "integrity":"<64 hex>"}
```

The verifier rejects: a corrupted field (the anchor covers the entire
closed field set), a forged decision label, an added `payload` field,
an unknown assurance status, and empty/absent evidence.
