# Generic OIDC human authentication plan

## Purpose

Issue #70 / work item **070**: enterprises keep existing identity
providers while operational access stays SEPARATE from policy approval
authority. Validate issuer/audience/signature/nonce/session and map
EXPLICIT operational roles; wrong issuer/audience, replay and an
operational role becoming policy-approval authority all deny;
document Okta/Entra. INV-001/003/005/006/007/010/011/012/013/014.
Blockers #24/#58 closed.

## Decisions

- `src/oidc.rs`: `IdpPolicy` (the approved issuer, audience and the
  EXPLICIT role map with per-role bounded scope claims), `IdClaims`
  (the parsed validated claims surface), `OperatorSession` (the
  authenticated session with a nonce-locked lifetime), and
  `authenticate()` (the validation gate with named denials).
- **Signature disclosure**: cryptographic verification (JWKS/RSA) is
  the identity provider's wire layer — this module consumes the
  ALREADY-VERIFIED claims and enforces issuer/audience/nonce/session
  policy (INV-005 fail-closed; the trust base is disclosed exactly per
  integrations row).
- **Replay denied**: a nonce authenticates at most once; a replayed
  ID token refuses (`ReplayDenied`) even within its validity.
- **Wrong issuer/audience deny** with the named classes; identity is
  host/policy-derived, never guest-asserted (INV-010).
- **Role mapping is explicit and approval-free**: only roles NAMED in
  the policy map exist; a claim carrying an unmapped role denies
  (`UnknownRoleDenied`); ANY mapping attempting to grant the policy-
  approval role refuses AT POLICY TIME (`ApprovalAuthorityDenied`)
  — operational access stays separate from policy approval authority
  (INV-006/011/012/013).
- `docs/enterprise/oidc.md` documents Okta/Entra configuration
  (issuer/audience/role-claim shapes, disclosed trust bases).
- Honest DECLARED session records; INV-014/015.

## Verification

`cargo test --locked --workspace --test issue_070 -- --nocapture`;
`just check`; `just deps`. Host-only.

## Security Impact

Federated operational identity without approval-authority inflation.

## Rollback

Remove `src/oidc.rs`, doc, tests, evidence, plan.
