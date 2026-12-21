# Fully self-hosted reference architecture plan

## Purpose

Issue #75 / work item **075**: core behavior stays usable WITHOUT a
Sovereign-operated service and WITHOUT a mandatory connectivity
vendor. Run ALL required control/artifact/identity/secret/telemetry
components self-hosted; Sovereign-operated domains unavailable —
nothing in the cores requires them. INV-001/005/006/007/011/012/014.
Blockers #74/#64/#67/#72 closed.

## Decisions

- `docs/enterprise/self-hosted.md`: the component substitutability
  table (control API — any node; artifact registry — customer's OCI;
  identity — customer IdP per 070/064; secrets — customer Vault per
  028; telemetry — customer OTLP collector per 065; connectivity —
  068/069 either, none mandatory), the air-gapped seed/rotation/
  expiry/update discipline (imports and root rotation explicit, never
  a TLS or signature bypass), and the vendor-independence evidence
  (INV-015 core claims: no vendor named in code).
- Cross-references name the enforcing modules; past-062 citations
  zero-padded with the divergence per the 074 citation key.
- `tests/issue_075.rs`: static pins over the document — the component
  table, the Tailscale-optional rule, the air-gap import discipline,
  the no-Sovereign-SaaS requirement and the INV-014 classification.

## Verification

`cargo test --locked --workspace --test issue_075 -- --nocapture`;
`just check`; `just deps`. Host-only.

## Rollback

Remove the doc and test suite.
