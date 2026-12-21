#![forbid(unsafe_code)]
//! Acceptance tests for issue #70 / work item 070: generic OIDC human
//! authentication — issuer/audience/nonce/session validated; explicit
//! operational role mapping; wrong issuer/audience, replay and an
//! operational role becoming policy-approval authority all denied.

use sovereign::oidc::{Authenticator, IdClaims, IdpPolicy, OPERATIONAL_ROLES, OidcError, RoleMap};

const ISSUER: &str = "https://idp.acme.example.com.cf9a2b37";
const AUDIENCE: &str = "sovereign-operations";

fn role_map() -> RoleMap {
    RoleMap::new(vec![
        (
            "operator".to_owned(),
            vec!["deploy-digest".to_owned(), "status".to_owned()],
        ),
        ("viewer".to_owned(), vec!["status".to_owned()]),
        ("auditor".to_owned(), vec!["provereport".to_owned()]),
    ])
    .expect("role map")
}

fn policy() -> IdpPolicy {
    IdpPolicy::new(ISSUER, AUDIENCE, role_map()).expect("policy")
}

fn claims() -> IdClaims {
    claims_with_role("operator")
}

fn claims_with_role(role: &str) -> IdClaims {
    IdClaims::new(
        ISSUER,
        AUDIENCE,
        "operator.mira@acme",
        "nonce-from-login-1",
        role,
    )
    .expect("claims")
}

// ---------------------------------------------------------------------------
// The happy authentication: validated claims map to an explicit role.
// ---------------------------------------------------------------------------

#[test]
fn validated_claims_map_to_explicit_operational_roles() {
    let mut authenticator = Authenticator::with_policy(policy());
    let session = authenticator
        .authenticate(claims(), "nonce-from-login-1", 10)
        .expect("authenticated");
    assert_eq!(session.subject(), "operator.mira@acme");
    assert_eq!(session.role(), "operator");
    assert_eq!(session.scopes(), ["deploy-digest", "status"]);
    // The window is 3600 ticks FROM AUTHENTICATION TIME (tick 10 here,
    // so the bound is 3610 — tick-inclusive).
    session.use_at(3610).expect("the bound tick is INCLUSIVE");
    assert_eq!(session.use_at(3611), Err(OidcError::SessionExpiredDenied));
    // The window expires FROM AUTHENTICATION TIME (the fresh-review
    // MEDIUM-2: a constant cap made sessions born-expired for any
    // long-lived process). A session authenticated at a late tick is
    // alive for its own 3600 ticks.
    let late = authenticator
        .authenticate(
            IdClaims::new(
                ISSUER,
                AUDIENCE,
                "operator.mira@acme",
                "nonce-late",
                "operator".to_owned().as_str(),
            )
            .expect("claims"),
            "nonce-late",
            100_000,
        )
        .expect("late authentication");
    late.use_at(100_000 + 3600)
        .expect("alive for the full window");
    // The confidentiality separation is documented in the session
    // record itself.
    assert!(
        session
            .coverage()
            .contains("no-approval-authority-carryable")
    );
    assert!(session.coverage().contains("nonce-consumed"));
}

#[test]
fn wrong_issuer_and_wrong_audience_deny_before_anything_else() {
    let mut authenticator = Authenticator::with_policy(policy());
    // A foreign issuer with the right audience.
    let wrong_issuer = IdClaims::new(
        "https://evil.example",
        AUDIENCE,
        "mira",
        "nonce-from-login-1",
        "operator",
    )
    .expect("claims");
    assert_eq!(
        authenticator.authenticate(wrong_issuer, "nonce-from-login-1", 10),
        Err(OidcError::WrongIssuerDenied)
    );
    // The right issuer with a foreign audience.
    let wrong_audience =
        IdClaims::new(ISSUER, "other-platform", "mira", "nonce-1", "operator").expect("claims");
    assert_eq!(
        authenticator.authenticate(wrong_audience, "nonce-1", 10),
        Err(OidcError::WrongAudienceDenied)
    );
    // Nothing authenticated through any of it.
    assert_eq!(authenticator.consumed_nonces(), 0);
}

#[test]
fn nonce_mismatch_and_replay_deny() {
    let mut authenticator = Authenticator::with_policy(policy());
    // The response nonce must be the login request's.
    assert_eq!(
        authenticator.authenticate(claims(), "a-different-nonce", 10),
        Err(OidcError::NonceMismatchDenied)
    );
    // The FIRST authentication consumes the nonce.
    authenticator
        .authenticate(claims(), "nonce-from-login-1", 10)
        .expect("first authentication");
    assert_eq!(authenticator.consumed_nonces(), 1);
    // The SAME nonce (a replayed token) denies — even a fresh role.
    assert_eq!(
        authenticator.authenticate(claims(), "nonce-from-login-1", 20),
        Err(OidcError::ReplayDenied)
    );
    assert_eq!(authenticator.consumed_nonces(), 1);
}

#[test]
fn operational_roles_never_carry_policy_approval_authority() {
    // A policy mapping an approval-authority role name: the vocabulary
    // itself refuses (unknown role class).
    // The approval-shaped role carries the DEDICATED class (the
    // fresh-review MEDIUM-1: the named denial now fires).
    assert_eq!(
        RoleMap::new(vec![(
            "policy-approver".to_owned(),
            vec!["approve-digest".to_owned()],
        )]),
        Err(OidcError::ApprovalAuthorityDenied)
    );
    // An admin-shaped variant refuses with the same class.
    assert_eq!(
        RoleMap::new(vec![("tenant-admin".to_owned(), vec!["full".to_owned()],)]),
        Err(OidcError::ApprovalAuthorityDenied)
    );
    // The role VOCABULARY is the explicit operational set: only four
    // roles exist, none carrying approval authority.
    assert_eq!(
        OPERATIONAL_ROLES,
        ["viewer", "operator", "deployer", "auditor"]
    );
    // A role-less (empty) map is an ACCEPTED degenerate policy that
    // authenticates nothing (fail-closed: every role claim then
    // denies) — an explicit decision, pinned here.
    assert!(RoleMap::new(Vec::new()).is_ok());
    // A guest-asserted identity has NO surface: the claims come from
    // the host policy's IdP (wrong issuer denied) and the role map is
    // finite — there is no API to add a role at authentication time.
    let mut authenticator = Authenticator::with_policy(policy());
    let self_promoted = IdClaims::new(
        ISSUER,
        AUDIENCE,
        "operator.mira@acme",
        "nonce-2",
        // An invented role claiming approval authority.
        "policy-approver",
    )
    .expect("claims");
    assert_eq!(
        authenticator.authenticate(self_promoted, "nonce-2", 10),
        Err(OidcError::ApprovalAuthorityDenied)
    );
}

#[test]
fn malformed_surfaces_refuse() {
    // Bad issuers at policy time: not https, wildcards, empty.
    for issuer in [
        "http://idp.example",
        "https://idp*",
        "",
        "https://idp with space",
    ] {
        assert!(
            IdpPolicy::new(issuer, AUDIENCE, role_map()).is_err(),
            "issuer {issuer:?} must refuse"
        );
    }
    // Unmapped roles refuse at policy time.
    assert!(RoleMap::new(vec![("sentinel".to_owned(), vec!["x".to_owned()])]).is_err());
    // Wildcard, colon-bearing and duplicate scopes refuse.
    assert!(RoleMap::new(vec![("viewer".to_owned(), vec!["*".to_owned()],)]).is_err());
    assert!(RoleMap::new(vec![("viewer".to_owned(), vec!["vault://x".to_owned()],)]).is_err());
    assert!(
        RoleMap::new(vec![(
            "viewer".to_owned(),
            vec!["a".to_owned(), "a".to_owned()],
        )])
        .is_err()
    );
    // Empty subjects/roles refuse at claim time.
    assert!(IdClaims::new(ISSUER, AUDIENCE, "", "nonce", "viewer").is_err());
    assert!(IdClaims::new(ISSUER, AUDIENCE, "mira", "", "viewer").is_err());
}
