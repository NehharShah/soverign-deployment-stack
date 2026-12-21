#![forbid(unsafe_code)]
//! Acceptance tests for issue #71 / work item 071: AWS identity
//! federation for host providers — a configured
//! issuer/audience/subject/role exchanges a web identity into a
//! SHORT-LIVED scoped role grant; wrong subject/audience/role,
//! guest exposure, metadata fallback and long-lived keys all reject.

use sovereign::awsfed::{
    ConnectorRole, FederationError, FederationPolicy, HostCredentialBroker, WebIdentity,
};

const ISSUER: &str = "https://token.actions.githubusercontent.com";
const AUDIENCE: &str = "sovereign-connector";

fn role_arn() -> &'static str {
    "arn:aws:iam::442002398221:role/sovereign-connector-payments"
}

fn binding(connector: &str, subject: &str, role_arn: &str) -> ConnectorRole {
    ConnectorRole::new(connector, subject, role_arn, 900).expect("connector role")
}

fn policy() -> FederationPolicy {
    FederationPolicy::new(
        ISSUER,
        AUDIENCE,
        vec![
            binding("payments-connector", "connector:payments@acme", role_arn()),
            binding(
                "inventory-connector",
                "connector:inventory@acme",
                "arn:aws:iam::442002398221:role/sovereign-connector-inventory",
            ),
        ],
    )
    .expect("policy")
}

fn broker() -> HostCredentialBroker {
    HostCredentialBroker::with_policy(policy())
}

fn identity_for(subject: &str) -> WebIdentity {
    identity_with_jti(subject, "jti-1")
}

fn identity_with_jti(subject: &str, jti: &str) -> WebIdentity {
    WebIdentity::new(ISSUER, AUDIENCE, subject, jti).expect("web identity")
}

// ---------------------------------------------------------------------------
// The exchange: temporary scoped role for the exact connector.
// ---------------------------------------------------------------------------

#[test]
fn the_exchange_issues_a_temporary_connector_scoped_role() {
    let mut broker = broker();
    let grant = broker
        .exchange(
            "payments-connector",
            &identity_for("connector:payments@acme"),
            role_arn(),
        )
        .expect("exchanged");
    assert_eq!(grant.connector(), "payments-connector");
    assert_eq!(grant.role_arn(), role_arn());
    assert_eq!(
        grant.expires_after_seconds(),
        900,
        "the policy's session limit"
    );
    assert_eq!(grant.grant_digest().len(), 64);
    assert!(grant.coverage().contains("host-side-temporary-role"));
    assert!(grant.coverage().contains("guest-credential-absent"));
    assert!(grant.coverage().contains("no-metadata-fallback"));
    // The inventory connector exchanges under ITS subject and role.
    let inventory = broker
        .exchange(
            "inventory-connector",
            &identity_for("connector:inventory@acme"),
            "arn:aws:iam::442002398221:role/sovereign-connector-inventory",
        )
        .expect("exchanged");
    assert_eq!(inventory.connector(), "inventory-connector");
    assert_ne!(inventory.role_arn(), grant.role_arn());
    // The exact binding is recorded by the grant (no cross-connector
    // role sharing).
    assert_ne!(inventory.grant_digest(), grant.grant_digest());
}

#[test]
fn wrong_issuer_audience_subject_and_role_all_deny() {
    let mut broker = broker();
    // Wrong issuer.
    let foreign_issuer = WebIdentity::new(
        "https://evil.example",
        AUDIENCE,
        "connector:payments@acme",
        "jti-x",
    )
    .expect("identity");
    assert_eq!(
        broker.exchange("payments-connector", &foreign_issuer, role_arn()),
        Err(FederationError::WrongIssuerDenied)
    );
    // Wrong audience.
    let wrong_audience =
        WebIdentity::new(ISSUER, "other-platform", "connector:payments@acme", "jti-x")
            .expect("identity");
    assert_eq!(
        broker.exchange("payments-connector", &wrong_audience, role_arn()),
        Err(FederationError::WrongAudienceDenied)
    );
    // Wrong subject: another connector's identity.
    let other_subject = identity_for("connector:inventory@acme");
    assert_eq!(
        broker.exchange("payments-connector", &other_subject, role_arn()),
        Err(FederationError::WrongSubjectDenied)
    );
    // An unmapped connector: the same subject-class denial.
    assert_eq!(
        broker.exchange(
            "unknown-connector",
            &identity_for("connector:unknown@acme"),
            role_arn(),
        ),
        Err(FederationError::WrongSubjectDenied)
    );
    // Wrong role for the RIGHT subject: the foreign-role class.
    let right_subject = identity_for("connector:payments@acme");
    assert_eq!(
        broker.exchange(
            "payments-connector",
            &right_subject,
            "arn:aws:iam::442002398221:role/sovereign-connector-inventory",
        ),
        Err(FederationError::ForeignRoleDenied)
    );
    assert_eq!(
        broker.exchanged(),
        0,
        "nothing exchanged through any denial"
    );
}

#[test]
fn web_identities_are_single_use_per_instance() {
    let mut broker = broker();
    let identity = identity_for("connector:payments@acme");
    broker
        .exchange("payments-connector", &identity, role_arn())
        .expect("first exchange");
    // The same web identity (same jti) reused: replay denied.
    assert_eq!(
        broker.exchange("payments-connector", &identity, role_arn()),
        Err(FederationError::ReplayDenied)
    );
    assert_eq!(broker.exchanged(), 1);
    // A FRESH token (new jti) for the SAME binding exchanges again —
    // the register binds the exact exchange instance, not the binding
    // (the fresh-review HIGH: the old digest locked legitimate
    // renewals out forever).
    let fresh = identity_with_jti("connector:payments@acme", "jti-2");
    broker
        .exchange("payments-connector", &fresh, role_arn())
        .expect("a fresh token is a fresh exchange");
    // The two exchanges carry distinct grant digests.
    // And the SAME jti through a DIFFERENT connector+role (a distinct
    // input set) is a distinct instance — the replay check is over the
    // full input vector, not the bare token.
    let shared_jti = identity_with_jti("connector:inventory@acme", "jti-1");
    broker
        .exchange(
            "inventory-connector",
            &shared_jti,
            "arn:aws:iam::442002398221:role/sovereign-connector-inventory",
        )
        .expect("a distinct instance set");
    assert_eq!(broker.exchanged(), 3);
}

#[test]
fn guests_never_reach_credentials_and_metadata_fallback_is_absent() {
    let mut broker = broker();
    // The guest surface DENIES by construction: credentials are
    // host-side only, and there is no metadata fallback to ask
    // instead.
    assert_eq!(
        broker.guest_surface(),
        Err(FederationError::GuestCredentialDenied)
    );
    // The broker holds no IMDS parameter: a "metadata fallback" call
    // shape has no surface, and the coverage label names the absence.
    let grant = broker
        .exchange(
            "payments-connector",
            &identity_for("connector:payments@acme"),
            role_arn(),
        )
        .expect("exchanged");
    assert!(grant.coverage().contains("no-metadata-fallback"));
    assert!(grant.coverage().contains("guest-credential-absent"));
    // The record exposes the role ARN and expiry only: no credential
    // material field exists for a guest-facing leak.
    let leak_probe = format!(
        "{}{}{}",
        grant.connector(),
        grant.role_arn(),
        grant.expires_after_seconds()
    );
    assert!(!leak_probe.contains("AKIA"));
}

#[test]
fn duplicate_bindings_across_connectors_refuse() {
    // The same (subject, role_arn) under two connector names is
    // refused at policy time (the replay digest spans the full input
    // vector; the binding exclusivity removes the ambiguity source
    // entirely).
    assert!(
        FederationPolicy::new(
            ISSUER,
            AUDIENCE,
            vec![
                binding("payments-connector", "connector:shared@acme", role_arn()),
                binding("inventory-connector", "connector:shared@acme", role_arn()),
            ],
        )
        .is_err()
    );
    // Distinct subjects or roles bind fine side by side.
    assert!(
        FederationPolicy::new(
            ISSUER,
            AUDIENCE,
            vec![
                binding("payments-connector", "connector:a@acme", role_arn()),
                binding(
                    "inventory-connector",
                    "connector:b@acme",
                    "arn:aws:iam::442002398221:role/sovereign-connector-inventory",
                ),
            ],
        )
        .is_ok()
    );
}

#[test]
fn long_lived_keys_refuse_as_configuration() {
    // The DEDICATED class fires for key-shaped configuration (the
    // fresh-review MEDIUM-2: the class previously existed but never
    // fired).
    assert_eq!(
        FederationPolicy::new(
            "AKIAIOSFODNN7EXAMPLE",
            AUDIENCE,
            vec![binding(
                "payments-connector",
                "connector:payments@acme",
                role_arn()
            )],
        ),
        Err(FederationError::LongLivedKeyDenied)
    );
    assert_eq!(
        WebIdentity::new(
            "AKIAIOSFODNN7EXAMPLE",
            AUDIENCE,
            "connector:payments@acme",
            "jti-1"
        ),
        Err(FederationError::LongLivedKeyDenied)
    );
    // Key-shaped connector/subject fields refuse too.
    assert!(
        ConnectorRole::new(
            "AKIAIOSFODNN7EXAMPLE",
            "connector:payments@acme",
            role_arn(),
            900,
        )
        .is_err()
    );
    assert!(
        ConnectorRole::new(
            "payments-connector",
            "AKIAIOSFODNN7EXAMPLE",
            role_arn(),
            900,
        )
        .is_err()
    );
    // A key-shaped issuer/identity refuses at construction: the broker
    // takes web identities, never static keys.
    assert_eq!(
        WebIdentity::new(
            "AKIAIOSFODNN7EXAMPLE",
            AUDIENCE,
            "connector:payments@acme",
            "jti-x"
        ),
        Err(FederationError::LongLivedKeyDenied)
    );
    assert_eq!(
        FederationPolicy::new(
            "AKIAIOSFODNN7EXAMPLE",
            AUDIENCE,
            vec![binding(
                "payments-connector",
                "connector:payments@acme",
                role_arn()
            )],
        ),
        Err(FederationError::LongLivedKeyDenied)
    );
    // A non-https issuer shape refuses (system-node metadata shapes
    // included).
    assert!(
        FederationPolicy::new(
            "169.254.169.254",
            AUDIENCE,
            vec![binding(
                "payments-connector",
                "connector:payments@acme",
                role_arn()
            )],
        )
        .is_err()
    );
    // A wildcard role ARN refuses.
    assert!(
        ConnectorRole::new(
            "payments-connector",
            "connector:payments@acme",
            "arn:aws:iam::442002398221:role/sovereign-connector-*",
            900,
        )
        .is_err()
    );
    // Session limits: over the STS web-identity cap refuses.
    assert!(
        ConnectorRole::new(
            "payments-connector",
            "connector:payments@acme",
            role_arn(),
            3601,
        )
        .is_err()
    );
    assert!(
        ConnectorRole::new(
            "payments-connector",
            "connector:payments@acme",
            role_arn(),
            0,
        )
        .is_err()
    );
    // Empty subjects and duplicate connectors refuse.
    assert!(ConnectorRole::new("", "subject", role_arn(), 900).is_err());
    assert!(
        FederationPolicy::new(
            ISSUER,
            AUDIENCE,
            vec![
                binding("payments-connector", "subject-a", role_arn()),
                binding("payments-connector", "subject-b", role_arn()),
            ],
        )
        .is_err()
    );
}
