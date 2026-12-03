# Provider semantic architecture plan

## Purpose

Issue #67 / work item **063**: AFTER the two concrete connectivity
implementations (068/069) and the identity (064) and telemetry (065)
cases exist, derive the MINIMAL shared semantic surface — no
premature generic traits, no provider-specific vocabulary in the core
API, no weaker adapter treated as equivalent.
INV-001/005/006/007/011/012/014. Blockers #63/#64/#65/#66 closed.

## Decisions

- `src/provider.rs`: `ConnectivityFacts` — the three semantic facts
  the two CONCRETE connectivity modules observably share (the
  approved destination, the bounded host scopes, the approved
  configuration digest). Derived FROM the concrete types
  (`TailnetPolicy`, `HostVpcRoute`) — no trait, two concrete
  adapters.
- **Core vocabulary is exactly three facts** (`FACTS_VOCABULARY`):
  destination, scopes, approval-digest. Nothing else enters the core,
  so no provider-specific vocabulary (tailnet-routing, VPC peers,
  WireGuard keys) leaks into the shared surface — asserted by tests.
- **No weaker-adapter equivalence.** `require_equivalence` refuses
  unless the digest AND destination AND scopes all match exactly: a
  scopes-subset adapter (weaker management surface) and a
  destination-widened adapter both deny with named classes. Digest
  equality is the arbiter — text-only similarity is never enough
  (INV-006/011/012).
- **Identity/telemetry use cases inform the labels only**: the core's
  coverage note records the derived architecture facts (identity is
  host-derived and non-authoritative; telemetry is a bounded channel)
  as vocabulary, not as generic interfaces.
- Honest DECLARED records. INV-015: no vendor.

## Verification

`cargo test --locked --workspace --test issue_063 -- --nocapture`;
`just check`; `just deps`. Host-only.

## Security Impact

Replaceability with a minimal, non-generic semantic core: the two
adapters state identical authority facts and a weaker one cannot
masquerade as equivalent.

## Rollback

Remove `src/provider.rs`, tests, evidence, plan.
