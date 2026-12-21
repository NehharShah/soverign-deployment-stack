# Optional host-side Tailscale provider plan

## Purpose

Issue #63 / work item **068**: private service access convenient
WITHOUT granting a compromised guest tailnet membership. The gateway
reaches ONE approved private service; node management/ingress stay
scoped; the guest cannot join the tailnet or scan members; a
Grants/ACL outage fails closed — never broad reachability.
INV-001/002/005/008/009/010/014. Blockers #26/#48 closed.
Per docs/enterprise/integrations.md P1 row: gateway route only, deny
route loss, no public fallback, WireGuard/provider API is the TCB
expansion when enabled.

## Decisions

- `src/tailscale.rs`: `PrivateService` (one approved host:port),
  `TailnetPolicy` (the independently approved membership: exactly one
  reachable private service, bounded node-management and ingress
  scopes, the semantic-configuration digest), and
  `HostTailscaleRoute` (the host-side record gated by ACL/grant
  evidence with a bounded validity).
- **One approved target.** A route attempt against ANY other
  destination refuses (`ForeignServiceDenied`) — member scanning and
  service enumeration wear a named class.
- **Guest membership is structurally absent.** No function returns a
  node key, auth key or join token for the guest; the guest surface
  record carries the hardening label only (compile-fail gate on
  forging a membership).
- **ACL/grant evidence expires and fails closed.** Renewal requires
  fresh evidence; an expired route denies (`RouteAuthorityExpired`);
  no public-internet fallback surface exists at all — the module has
  no fallback constructor and the test pins a second attempt after
  expiry still refusing.
- **Honest status.** The route record is DECLARED with the coverage
  label naming what is NOT claimed (guest isolation is the runtime
  stack's, upstream equality is not claimed). INV-015: provider-
  neutral — no tailnet vendor is imported; the membership is
  configuration the HOST consumes.

## Verification

`cargo test --locked --workspace --test issue_068 -- --nocapture`;
`just check`; `just deps`. Host-only.

## Security Impact

Express convenience without inflation: exactly one route, expiring
evidence, guest-side membership absent by construction. DECLARED at
the policy layer; runtime enforcement stays upstream.

## Rollback

Remove `src/tailscale.rs`, tests, evidence, plan.
