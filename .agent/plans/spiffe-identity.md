# SPIFFE/SPIRE host-identity integration plan

## Purpose

Issue #65 / work item **064**: host facts map to a scoped SVID under
an explicit trust domain and federation; enterprise identity without
accepting guest-selected identities. Guest selector spoof, wrong
trust domain/bundle, stale SVID and broad Workload API access all
deny. INV-001/003/005/010/012/013/014. Blockers #23/#25 closed.

## Decisions

- `src/spiffe.rs`: `TrustDomain` (validated, no wildcards/scheme
  forge), explicit `Federation` (trust-domain → approved bundle-root
  digest allow-list), `HostSvid` (the mapped scoped identity) and
  `SvidMapper` (the Workload API surface).
- **Identity derives from host facts only** (INV-010): a SVID is
  minted from the identity registry's `authorize` result (instance
  id, generation, principal, policy digest) — there is no guest
  input at all, and a self-asserted selector has no path
  (structurally, the mapper takes HostFacts+\registry).
- **Scoped SVID**: the SPIFFE ID path is the record's principal and
  instance id; claims carry the policy digest, so identity does NOT
  grant policy (INV-012/013 — explainable and non-inflating).
- **Workload API scoped**: a request for another workload's SVID
  denies (`CrossWorkloadDenied`); a spoofed client (guest self-ID)
  cannot reach any mapper path.
- **Federation explicit**: trust domains outside the registry refuse
  (`TrustDomainDenied`), a wrong bundle root refuses
  (`BundleRootDenied`).
- **Stale SVIDs deny**: the mapped identity carries a bounded
  validity tick; past it, every use refuses (`StaleSvidDenied`).
- Honest DECLARED records; INV-015 (no vendor; SPIFFE ID format
  consumed, no SPIRE API).

## Verification

`cargo test --locked --workspace --test issue_064 -- --nocapture`;
`just check`; `just deps`. Host-only.

## Security Impact

Enterprise identity federation without identity inflation or
self-asserted guests. DECLARED at the mapper; enforcement upstream.

## Rollback

Remove `src/spiffe.rs`, tests, evidence, plan.
