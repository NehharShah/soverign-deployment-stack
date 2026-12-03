# AWS identity federation for host connectors plan

## Purpose

Issue #71 / work item **071**: host integrations use TEMPORARY
permissions — no long-lived control-plane keys, no guest metadata
credentials. A configured issuer/audience/subject/role exchanges a
web identity into a SHORT-LIVED scoped role for the EXACT connector;
wrong subject/audience/role, guest exposure and metadata fallback all
deny. INV-001/003/005/006/007/010/011/012/013/014. Blockers #32/#70
closed.

## Decisions

- `src/awsfed.rs`: `FederationPolicy` (issuer/audience + the EXPLICIT
  connector->role mapping with session limits; no static key field
  exists), `WebIdentity` (the verified OIDC claim surface), and
  `HostCredentialBroker` (the exchange gate issuing
  `TemporaryRoleGrant` records).
- **No long-lived keys**: a policy carries no static access key; a
  configuratattempt with key-shaped material refuses
  (`LongLivedKeyDenied`).
- **Metadata fallback is structurally absent**: the broker takes NO
  IMDS parameter, has no fallback surface, and a guest request for
  credentials denies (`GuestCredentialDenied`) — guests hold no
  federation path (INV-009/003).
- **Exchange validates the exact binding**: issuer/audience/subject
  AND the connector's approved role ARN must all match
  (`WrongIssuerDenied`/`WrongAudienceDenied`/`WrongSubjectDenied`/
  `ForeignRoleDenied`); a web identity token is single-use
  (`ReplayDenied`).
- **Temporary and scoped**: grants carry a duration bound (max
  enforced from the policy) and name the exact connector; the host-side
  credential surface never reaches a guest (the record exposes the
  role ARN and expiry only — credential MATERIAL stays with the host
  wire layer, disclosed).
- Honest DECLARED exchange records (INV-014); INV-015.

## Verification

`cargo test --locked --workspace --test issue_071 -- --nocapture`;
`just check`; `just deps`. Host-only.

## Security Impact

Temporary host-side role grants replace long-lived keys; guests have
no path; the trust base (STS/IdP wire) disclosed.

## Rollback

Remove `src/awsfed.rs`, tests, evidence, plan.
