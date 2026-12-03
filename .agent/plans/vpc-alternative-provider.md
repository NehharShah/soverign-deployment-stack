# WireGuard/native-VPC alternative provider plan

## Purpose

Issue #64 / work item **069**: provider replaceability needs a
working alternative preserving the SAME authority limits. The same
approved operation works without Tailscale; a provider replacement
cannot silently widen CIDRs, expose node management or alter
semantic authorization. INV-001/002/005/008/009/010/014. Blocker #63
(now work item 068) closed.

## Decisions

- `src/vpcroute.rs`: `HostVpcRoute` — the native-VPC/provider-route
  equivalent consuming THE SAME provider-neutral policy artifacts
  (`tailscale::TailnetPolicy` via `PrivateService` + `HostScopes`,
  the same approved digest), tagged with a provider identity.
- **Parity is comparable and enforceable**: the comparison harness
  drives the SAME approved operation through both routes and requires
  equal records (same approved destination, same scopes, same policy
  digest); require_parity is the consuming enforcement path, actual
  network scopes compared, per the integrations doc.
- **No silent widening**: a destination inside the approved service's
  CIDR neighborhood but not the approved host denies
  (`CidrWideningDenied`); any non-approved destination denies
  (`ForeignServiceDenied`); host management surfaces cannot be
  exposed through the alternative provider because the scopes are the
  SAME reviewed claims — a replacement cannot mint new ones.
- **Semantic authorization unchanged**: the attempt still evaluates
  against the identical policy digest; a cross-provider renewal with a
  different digest refuses.
- **Fail closed, no fallback**: expired endpoint-ACL evidence denies
  everything until renewed — exactly like the 068 route; no
  public-fallback surface exists.
- Honest DECLARED records with explicit not-claimed labels.
  INV-015: two concrete providers, no generic trait.

## Verification

`cargo test --locked --workspace --test issue_069 -- --nocapture`;
`just check`; `just deps`. Host-only.

## Security Impact

Replaceability demonstrated by construction: the SAME approved
content through a second provider, with widening/management/
authorization drift as named denials.

## Rollback

Remove `src/vpcroute.rs`, tests, evidence, plan.
