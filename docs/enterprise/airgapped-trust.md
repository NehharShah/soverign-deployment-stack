# Air-gapped deployment: verified artifact and trust updates

Work item **076** (per `docs/enterprise/integrations.md` P1-adjacent
air-gapped row: "explicit import, root rotation, expiry and update
procedures; never a TLS or signature bypass"). Companion to the
self-hosted architecture (#075) and its DECLARED import composition.

Status (INV-014): the import LEDGER is ENFORCED (the mechanic is
implemented: `src/airgate.rs`); the import PROCEDURE below is the
DECLARED operator process pinned by the test suite; live air-gap
execution is UNKNOWN.

CITATION KEY: `#0NN` names the WORK ITEM; work-item numbers and issue
numbers diverge at work item 063 and later.

## Inventory of offline artifacts and trust roots

| Class | Examples | Expiry | Enforcing surface |
|---|---|---|---|
| Artifacts | images, SBOMs, provenance bundles | per-import expiry claim | #076 ledger + #050 digest / #051 SBOM / #052 signature / #053 provenance gates |
| Verify roots | cosign key chains, SLSA trust roots, customer-held media | rotation-bounded | #052/#053 policies; the #061 ledger records the rotation |
| Operator identity | OIDC issuer credentials (customer IdP, #070) | session bounds | #070 sessions |
| Connector identity | federation web identities (#071) | jti single-use + session cap | #071 broker |
| Telemetry | the customer collector's own config (#065) | bounded buffers | #065 telemetry |
| Deployment state | the #072 CRD specs with their #061 approvals | approval-bound | #072 operator |

## The import verification procedure (reproducible, step by step)

Every offline artifact passes through the LEDGER with its claim; the
procedure is exactly what `src/airgate.rs` enforces:

1. **State the claim**: canonical digest (`ImportClaim::new` refuses a
   mutable tag or malformed reference as MISSING TRUST METADATA —
   `MissingTrustMetadata`), the trust-bundle generation the evidence
   was produced under, and the expiry tick.
2. **Generation EQUALITY**: the ledger accepts evidence produced
   under EXACTLY its current generation — an older generation is
   stale and a newer (pre-rotation) one is unrotated; both refuse
   with the same named class (`StaleOrExpiredEvidence`).
   `rotate` is the ONLY way a generation becomes current, strictly
   forward (the fresh-review H3 fix — the one-directional check
   previously admitted future-generation relabeling).
3. **Expiry check**: an expired claim refuses
   (`StaleOrExpiredEvidence{reason: expiry}`) even if every other
   field is perfect.
4. **Audit check**: the audit key is (digest, GENERATION) — re-
   verification under a NEW generation audits as a NEW record, so the
   rotation procedure ALWAYS completes for already-imported artifacts
   and expired artifacts renew (the fresh-review C1 fix: the old
   duplicate-digest refusal made the procedure structurally
   impossible). Re-verifying under the SAME (digest, generation) only
   extends the expiry FORWARD; anything else refuses
   `DuplicateRefused` with its own counter (the fresh-review H2 fix —
   duplicate, unaudited, stale and rotations each carry SEPARATE
   counters). A BULK import without per-artifact evidence is recorded
   in the unaudited count — unaudited quantities NEVER enter the
   audited set.
5. **NO FALLBACK**: at every refusal there is no "fetch online", no
   unsigned import, no temporary-trust path. The acceptance suite
   pins the per-class refusal accounting and the empty audited set
   after refusals. THE GENERATION CEILING (4096) is enforced and
   disclosed: past it, rotation refuses and reaching the ceiling is
   an operator procedure concern, not a silent failure.

## Rotation, expiry and update procedure

- **Root rotation**: rotate() to the new generation; re-verify every
  still-active artifact under it (a NEW audited record per (digest,
  generation) — the procedure always completes, the fresh-review C1
  fix). Past-generation evidence goes stale — the ledger names it and
  FUTURE generations refuse equally; silently accepting old- or
  future-generation evidence is impossible.
- **Expiry**: every import claims an expiry; expired evidence refuses
  at the ledger, and the downstream gates (#052 freshness) run at
  import time on top.
- **Updates**: update bundles enter as ordinary imports (step 1-5)
  with their OWN signatures by the customer's keyholders (#061
  records the approval); auto-pull has no surface.

## Telemetry and observability offline

Imports, refusals and rotations are all ledger records with named
counts (`refused_accounting`); the boundary between this module and
the #065 telemetry channel is the same collector-only rule — nothing
teleports events to a Sovereign endpoint (there is no such surface).

## What never happens (INV-014: UNSUPPORTED)

- An import without complete trust metadata.
- Expired evidence accepted.
- An unaudited bulk import entering the audited set.
- An online or unsigned fallback after a refusal.
- An implicit (non-explicit) trust rotation.
- Out-of-band root reuse across generations.
