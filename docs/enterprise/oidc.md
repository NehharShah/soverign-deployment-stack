# Operator OIDC configuration (Okta / Entra)

Configuration for work item **070** (`src/oidc.rs`): human operators
authenticate through an EXISTING identity provider while operational
access stays separate from policy-approval authority.

## The contract (provider-neutral core)

| Property | Sovereign surface |
|---|---|
| Approved identity provider | `IdpPolicy::new(issuer, audience, roles)` — exactly one https issuer, one audience |
| Authentication gate | `Authenticator::authenticate(claims, request_nonce, tick)` — issuer/audience/nonce/role validated fail-closed |
| Nonce replay | A nonce authenticates at most once (`ReplayDenied`), even within token validity |
| Role mapping | EXPLICIT finite vocabulary (`viewer`/`operator`/`deployer`/`auditor`), each with bounded scope claims (no wildcards, no `scheme:` shapes). Matching is CASE-EXACT with no normalization: an IdP group named `Operator` is NOT the mapped role — map the exact lowercase values |
| Approval separation | No operational role carries policy-approval authority; an approval-authority claim denies at map time and at authentication time |

## Configuring Okta

- Authorization server: the canonical issuer URL `https://<org>.okta.com/oauth2/<server-id>` — set as the `issuer` in `IdpPolicy::new`.
- Audience: the OAuth2 client id the operators' ID tokens assert — set as `audience`.
- Role claim: groups or a custom claim; map the claim values onto the four operational roles in `RoleMap::new`. Groups carrying approval semantics MUST NOT be mapped (the map rejects them: they are not in the operational vocabulary).
- Disclosure: token SIGNATURE verification (the JWKS/RSA check) is performed by the IdP integration layer before claims reach `Authenticator`; this module enforces issuer/audience/nonce/role policy on already-verified claims.

## Configuring Microsoft Entra ID

- Issuer: `https://login.microsoftonline.com/<tenant-id>/v2.0`.
- Audience: the application (client) id.
- Role claim: app roles (`roles` claim) — map each app role explicitly; leave approval-scoped app roles unmapped.
- Nonce: Entra supports the OIDC `nonce` parameter on authorization-code flows; the nonce echo MUST be enforced with `authenticate`.
- Same signature-verification disclosure as Okta above.

## What never happens (INV-014: UNSUPPORTED)

- CI/build identities authenticating as operators (INV-007 boundary).
- An operator role granting, renewing or approving a deployment grant (INV-006/012).
- Guest-asserted identity reaching the mapper (INV-010).
- Bulk identity enumeration surfaces (every session is one
  authenticated subject's record).
