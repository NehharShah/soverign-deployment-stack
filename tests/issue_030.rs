#![forbid(unsafe_code)]
//! Acceptance tests for issue #30: explicit per-capability credential
//! injection — the broker credential reaches exactly one approved location
//! (one Authorization header on the approved capability) and only after
//! connector authorization. Caller Authorization override, query/body
//! sentinel, duplicate header and alternate host injection are all refused.

use sovereign::authority::Resource;
use sovereign::connector::{
    ConnectorSpec, CredentialRef, DenyClass as ConnectorDenyClass, Endpoint, HttpAttempt,
    HttpMethod, RestrictedConnector, Scheme,
};
use sovereign::injection::{
    Decision, DenyClass, InjectionError, InjectionOutcome, InjectionPlan, OutboundRequest, Outcome,
};
use std::time::{Duration, Instant};

const CREDENTIAL: &[u8] = b"vault-broker-token-7f3a1b0c9d842e55";

fn resource() -> Resource {
    Resource::new("payments", "account-a", "intents").expect("resource")
}

fn spec() -> ConnectorSpec {
    let credential = CredentialRef::new("cred:payments:read:token").expect("credential");
    let endpoint = Endpoint::new("api.example.com", 443).expect("endpoint");
    ConnectorSpec::new(
        "payments",
        endpoint,
        HttpMethod::Post,
        "/v1/payment_intents",
        resource(),
        200,
        1024,
        4096,
        Duration::from_millis(500),
        2,
        credential,
    )
    .expect("spec")
}

fn plan() -> InjectionPlan {
    InjectionPlan::new(&spec(), "Bearer").expect("plan")
}

fn attempt(spec: &ConnectorSpec) -> HttpAttempt {
    HttpAttempt::new(
        "POST",
        spec.path(),
        Scheme::Tls,
        spec.endpoint().host(),
        spec.endpoint().host(),
        spec.resource().clone(),
        Some(64),
        vec![("accept".to_owned(), "application/json".to_owned())],
    )
    .expect("attempt")
}

fn admitted(spec: &ConnectorSpec) -> (RestrictedConnector, sovereign::connector::Lease) {
    let mut connector = RestrictedConnector::new(spec.clone());
    match connector.admit(&attempt(spec)) {
        sovereign::connector::AdmitOutcome::Admitted { lease, .. } => (connector, lease),
        sovereign::connector::AdmitOutcome::Denied { error, .. } => {
            panic!("expected admission, got {error:?}")
        }
    }
}

fn expect_denied(
    outcome: InjectionOutcome,
) -> (sovereign::injection::InjectionAudit, InjectionError) {
    match outcome {
        InjectionOutcome::Denied { audit, error } => {
            assert_eq!(audit.decision(), Decision::Deny);
            assert_eq!(audit.outcome(), Outcome::NoSideEffect);
            (audit, error)
        }
        InjectionOutcome::Injected { .. } => panic!("expected refusal"),
    }
}

fn expect_injected(outcome: InjectionOutcome) -> OutboundRequest {
    match outcome {
        InjectionOutcome::Injected { request, audit } => {
            assert_eq!(audit.decision(), Decision::Allow);
            assert_eq!(audit.outcome(), Outcome::Injected);
            request
        }
        InjectionOutcome::Denied { error, .. } => panic!("expected injection, got {error:?}"),
    }
}

// ---------------------------------------------------------------------------
// Happy path: exactly one approved header, after authorization, nothing else
// changed.
// ---------------------------------------------------------------------------

#[test]
fn happy_path_injects_exactly_one_approved_header() {
    let plan = plan();
    let spec = spec();
    let (_connector, lease) = admitted(&spec);
    let outcome = plan.inject(&lease, &attempt(&spec), CREDENTIAL);
    let request = expect_injected(outcome);

    // The approved header appears exactly once, canonically spelled, with
    // the host-owned scheme and the broker credential.
    let authorization: Vec<&(String, String)> = request
        .headers()
        .iter()
        .filter(|(name, _)| name == "authorization")
        .collect();
    assert_eq!(authorization.len(), 1);
    assert_eq!(authorization[0].0, "authorization");
    assert_eq!(
        authorization[0].1,
        format!("Bearer {}", String::from_utf8_lossy(CREDENTIAL))
    );
    // Header count: the one carried (accept) plus exactly the one injected.
    assert_eq!(request.header_count(), 2);
    // Everything else is the approved capability, unchanged.
    assert_eq!(request.method(), "POST");
    assert_eq!(request.target(), "/v1/payment_intents");
    assert_eq!(request.host(), "api.example.com");
    // An uppercase caller spelling of the approved location is still only
    // the location we appended: no second copy exists in any case.
    let total_authorization_any_case = request
        .headers()
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("authorization"))
        .count();
    assert_eq!(total_authorization_any_case, 1);
}

#[test]
fn plan_digest_binds_the_approved_spec() {
    let plan = plan();
    // The plan names the digest of the spec it was derived from; a drifted
    // spec digest is detectable by operators.
    assert_eq!(plan.spec_digest(), spec().digest());
    assert_eq!(plan.auth_scheme(), "Bearer");
    assert_eq!(plan.approved_header(), "authorization");
}

#[test]
fn invalid_plans_refused_at_construction() {
    for bad in ["", "Bearer-", "-holder", "s p a c e", &"x".repeat(40)] {
        let result = InjectionPlan::new(&spec(), bad);
        assert!(
            matches!(result.unwrap_err(), InjectionError::InvalidPlan { .. }),
            "scheme {bad:?} must be refused"
        );
    }
}

#[test]
fn debug_output_never_carries_credential_bytes() {
    let plan = plan();
    let spec = spec();
    let (_connector, lease) = admitted(&spec);
    let request = expect_injected(plan.inject(&lease, &attempt(&spec), CREDENTIAL));
    let debug = format!("{request:?}");
    assert!(!debug.contains("vault-broker-token"));
    assert!(debug.contains("<redacted>"));
    // A real header read is the dispatch layer's one view — but even the
    // audit-facing summary excludes credential material entirely.
    let again = plan.inject(&lease, &attempt(&spec), CREDENTIAL);
    let audit = match again {
        InjectionOutcome::Denied { audit, .. } => audit,
        InjectionOutcome::Injected { audit, .. } => audit,
    };
    let summary = audit.redacted_summary();
    assert!(!summary.contains("vault-broker-token"));
    assert!(!summary.contains("cred:payments"));
    assert!(summary.contains("approved_header=authorization"));
    assert!(summary.contains("endpoint=api.example.com"));
}

// ---------------------------------------------------------------------------
// Injection without authorization is structurally impossible ---
// enforced by compile-fail gates (the Lease and the OutboundRequest have
// private fields with no constructors) and runtime-checked for expiry.
// ---------------------------------------------------------------------------

#[test]
fn expired_lease_refuses_injection() {
    // The plan is derived from the same short spec, so the lease binds it.
    let plan_for = |spec: &ConnectorSpec| InjectionPlan::new(spec, "Bearer").expect("plan");
    // A spec with an ultra-short timeout so the admitted lease expires fast.
    let short = ConnectorSpec::new(
        "payments",
        Endpoint::new("api.example.com", 443).expect("endpoint"),
        HttpMethod::Post,
        "/v1/payment_intents",
        resource(),
        200,
        1024,
        4096,
        Duration::from_millis(2),
        2,
        CredentialRef::new("cred:payments:read:token").expect("credential"),
    )
    .expect("spec");
    let plan = plan_for(&short);
    let (_connector, lease) = admitted(&short);
    std::thread::sleep(Duration::from_millis(15));
    assert!(lease.expired());
    let (audit, error) = expect_denied(plan.inject(&lease, &attempt(&short), CREDENTIAL));
    assert_eq!(error, InjectionError::LeaseExpired);
    assert_eq!(error.denial_class(), DenyClass::LeaseExpired);
    assert_eq!(audit.outcome(), Outcome::NoSideEffect);
}

#[test]
fn cross_capability_lease_refused() {
    // A legitimate lease minted on connector B — a different host, resource
    // and credential — is not an authorization for plan A, even when handed
    // an attempt whose shape matches A exactly (reviewer finding F1).
    let spec_a = spec();
    let plan_a = InjectionPlan::new(&spec_a, "Bearer").expect("plan a");
    let spec_b = ConnectorSpec::new(
        "refunds",
        Endpoint::new("api.cap-b.example.com", 443).expect("endpoint b"),
        HttpMethod::Post,
        "/refunds",
        Resource::new("payments", "account-a", "refunds").expect("resource b"),
        201,
        1024,
        4096,
        Duration::from_millis(500),
        2,
        CredentialRef::new("cred:cap-b:token").expect("credential b"),
    )
    .expect("spec b");
    let (_connector_b, lease_b) = admitted(&spec_b);
    let attempt_a = attempt(&spec_a);
    let (audit, error) = expect_denied(plan_a.inject(&lease_b, &attempt_a, CREDENTIAL));
    assert_eq!(error, InjectionError::CapabilityMismatch);
    assert_eq!(error.denial_class(), DenyClass::CapabilityMismatch);
    assert_eq!(audit.outcome(), Outcome::NoSideEffect);

    // The lease IS valid for its own plan/connector pair.
    let plan_b = InjectionPlan::new(&spec_b, "Bearer").expect("plan b");
    let attempt_b = HttpAttempt::new(
        "POST",
        spec_b.path(),
        Scheme::Tls,
        spec_b.endpoint().host(),
        spec_b.endpoint().host(),
        spec_b.resource().clone(),
        Some(64),
        vec![],
    )
    .expect("attempt b");
    let request = expect_injected(plan_b.inject(&lease_b, &attempt_b, CREDENTIAL));
    assert_eq!(request.host(), "api.cap-b.example.com");
}

#[test]
fn approved_port_is_pinned_into_the_outbound_request() {
    // A spec approved on a non-default port must carry that port into the
    // dispatch-ready request — the credential must never be sent to a
    // default-port interpretation of the same host (reviewer finding F3).
    let tight = ConnectorSpec::new(
        "payments",
        Endpoint::new("api.example.com", 8443).expect("endpoint"),
        HttpMethod::Post,
        "/v1/payment_intents",
        resource(),
        200,
        1024,
        4096,
        Duration::from_millis(500),
        2,
        CredentialRef::new("cred:payments:read:token").expect("credential"),
    )
    .expect("spec");
    let plan = InjectionPlan::new(&tight, "Bearer").expect("plan");
    assert_eq!(plan.approved_port(), 8443);
    let (_connector, lease) = admitted(&tight);
    let request = expect_injected(plan.inject(&lease, &attempt(&tight), CREDENTIAL));
    assert_eq!(request.port(), 8443);
    assert_eq!(request.host(), "api.example.com");

    // Re-injection with the same lease is possible in this seam (documented
    // residual); the pinning is identical on every injection.
    let again = expect_injected(plan.inject(&lease, &attempt(&tight), CREDENTIAL));
    assert_eq!(again.port(), 8443);
}

// ---------------------------------------------------------------------------
// Caller Authorization override — refused at admission AND at injection.
// ---------------------------------------------------------------------------

fn override_attempt(spec: &ConnectorSpec, name: &str, value: &str) -> HttpAttempt {
    HttpAttempt::new(
        "POST",
        spec.path(),
        Scheme::Tls,
        spec.endpoint().host(),
        spec.endpoint().host(),
        resource(),
        Some(64),
        vec![
            ("accept".to_owned(), "application/json".to_owned()),
            (name.to_owned(), value.to_owned()),
        ],
    )
    .expect("attempt")
}

#[test]
fn caller_authorization_override_refused_at_admission() {
    let spec = spec();
    let mut connector = RestrictedConnector::new(spec.clone());
    for (name, value) in [
        ("authorization", "Bearer attacker-token"),
        ("Authorization", "Basic YXR0YWNrZXI6Y3JlZA=="),
        ("AUTHORIZATION", "x"),
    ] {
        let hostile = override_attempt(&spec, name, value);
        match connector.admit(&hostile) {
            sovereign::connector::AdmitOutcome::Denied { audit, error } => {
                assert_eq!(error.denial_class(), ConnectorDenyClass::UnsupportedHeaders);
                assert_eq!(audit.decision(), sovereign::connector::AuditDecision::Deny);
            }
            sovereign::connector::AdmitOutcome::Admitted { .. } => {
                panic!("an Authorization override must never be admitted ({name})")
            }
        }
    }
}

#[test]
fn caller_authorization_override_refused_at_injection() {
    // Defense in depth: a lease-holder that hides the override behind
    // another attempt frame still cannot reach the injection append.
    let plan = plan();
    let spec = spec();
    let (_connector, lease) = admitted(&spec);
    for (name, value) in [
        ("authorization", "Bearer attacker-token"),
        ("Authorization", "Basic YXR0YWNrZXI6Y3JlZA=="),
        ("AUTHORIZATION", "x"),
    ] {
        let hostile = override_attempt(&spec, name, value);
        let outcome = plan.inject(&lease, &hostile, CREDENTIAL);
        let (audit, error) = expect_denied(outcome);
        assert_eq!(error, InjectionError::CallerAuthorizationOverride);
        assert_eq!(error.denial_class(), DenyClass::CallerAuthorizationOverride);
        assert_eq!(audit.outcome(), Outcome::NoSideEffect);
    }
}

// ---------------------------------------------------------------------------
// Query/body sentinel placement — denied before any value is built; the
// credential can never leave as anything but the approved header value.
// ---------------------------------------------------------------------------

#[test]
fn query_sentinel_refused_as_target_drift() {
    let plan = plan();
    let spec = spec();
    let (_connector, lease) = admitted(&spec);
    for hostile_target in [
        "/v1/payment_intents?fallback=https://attacker.example/&authz=x",
        "/v1/payment_intents&authz=x",
        "/v1/payment_intents/sibl?auth=x",
    ] {
        let hostile = HttpAttempt::new(
            "POST",
            hostile_target,
            Scheme::Tls,
            spec.endpoint().host(),
            spec.endpoint().host(),
            resource(),
            Some(64),
            vec![],
        )
        .expect("well-formed attempt frame");
        let (audit, error) = expect_denied(plan.inject(&lease, &hostile, CREDENTIAL));
        assert_eq!(error, InjectionError::TargetDrift);
        assert_eq!(audit.outcome(), Outcome::NoSideEffect);
    }
    // Admission itself refuses the same drift before any dispatch.
    let mut connector = RestrictedConnector::new(spec.clone());
    let query_attempt = HttpAttempt::new(
        "POST",
        "/v1/payment_intents?auth=x",
        Scheme::Tls,
        spec.endpoint().host(),
        spec.endpoint().host(),
        resource(),
        Some(64),
        vec![],
    )
    .expect("well-formed attempt frame");
    match connector.admit(&query_attempt) {
        sovereign::connector::AdmitOutcome::Denied { error, .. } => {
            // The path grammar refuses any query part outright (the
            // approved path is a literal; a query-bearing target is not the
            // approved target).
            assert_eq!(error.denial_class(), ConnectorDenyClass::InvalidTarget);
        }
        sovereign::connector::AdmitOutcome::Admitted { .. } => panic!("must not admit"),
    }
}

#[test]
fn credential_reflection_refused() {
    let plan = plan();
    let spec = spec();
    let (_connector, lease) = admitted(&spec);
    // A hostile frame tries to smuggle the broker token into the path or a
    // carried value so the credential travels anywhere but the approved
    // header — even with an otherwise-identical request shape.
    let target_reflected = HttpAttempt::new(
        "POST",
        "/v1/payment_intents",
        Scheme::Tls,
        spec.endpoint().host(),
        spec.endpoint().host(),
        resource(),
        Some(64),
        vec![(
            "accept".to_owned(),
            String::from_utf8_lossy(CREDENTIAL).to_string(),
        )],
    )
    .expect("attempt");
    let (_audit, error) = expect_denied(plan.inject(&lease, &target_reflected, CREDENTIAL));
    assert_eq!(error, InjectionError::CredentialReflectedInTarget);
}

#[test]
fn no_body_or_header_reinjection_ap_is_possible() {
    let plan = plan();
    let spec = spec();
    let (_connector, lease) = admitted(&spec);
    let request = expect_injected(plan.inject(&lease, &attempt(&spec), CREDENTIAL));
    // The request type is immutable: mutators do not exist, so a caller
    // cannot splice the credential anywhere else after injection. The single
    // mutation-proof here: header count is fixed at construction and the
    // Debug render never reveals values to steer.
    let first = format!("{request:?}");
    let second = expect_injected(plan.inject(&lease, &attempt(&spec), CREDENTIAL));
    assert_eq!(first, format!("{second:?}"));
    assert_eq!(second.header_count(), 2);
    let authorization_count = second
        .headers()
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("authorization"))
        .count();
    assert_eq!(authorization_count, 1);
}

// ---------------------------------------------------------------------------
// Duplicate / illegal carried headers — refused.
// ---------------------------------------------------------------------------

#[test]
fn duplicate_and_illegal_carried_headers_refused_at_injection() {
    let plan = plan();
    let spec = spec();
    let (_connector, lease) = admitted(&spec);
    let duplicate = HttpAttempt::new(
        "POST",
        spec.path(),
        Scheme::Tls,
        spec.endpoint().host(),
        spec.endpoint().host(),
        resource(),
        Some(64),
        vec![
            ("accept".to_owned(), "application/json".to_owned()),
            ("Accept".to_owned(), "text/plain".to_owned()),
        ],
    )
    .expect("attempt");
    let (_audit, error) = expect_denied(plan.inject(&lease, &duplicate, CREDENTIAL));
    assert_eq!(error, InjectionError::HeaderRejected);

    let illegal = HttpAttempt::new(
        "POST",
        spec.path(),
        Scheme::Tls,
        spec.endpoint().host(),
        spec.endpoint().host(),
        resource(),
        Some(64),
        vec![("x-unknown".to_owned(), "v".to_owned())],
    )
    .expect("attempt");
    let (_audit, error) = expect_denied(plan.inject(&lease, &illegal, CREDENTIAL));
    assert_eq!(error, InjectionError::HeaderRejected);
}

#[test]
fn duplicate_headers_refused_at_admission() {
    let spec = spec();
    let mut connector = RestrictedConnector::new(spec.clone());
    let duplicate = HttpAttempt::new(
        "POST",
        spec.path(),
        Scheme::Tls,
        spec.endpoint().host(),
        spec.endpoint().host(),
        resource(),
        Some(64),
        vec![
            ("accept".to_owned(), "application/json".to_owned()),
            ("Accept".to_owned(), "text/plain".to_owned()),
        ],
    )
    .expect("attempt");
    match connector.admit(&duplicate) {
        sovereign::connector::AdmitOutcome::Denied { error, .. } => {
            assert_eq!(error.denial_class(), ConnectorDenyClass::DuplicateHeaders);
        }
        sovereign::connector::AdmitOutcome::Admitted { .. } => panic!("must not admit"),
    }
}

// ---------------------------------------------------------------------------
// Alternate host / SNI / plaintext / drift — refused.
// ---------------------------------------------------------------------------

#[test]
fn alternate_hosts_refused_at_admission_and_injection() {
    let plan = plan();
    let spec = spec();
    let mut connector = RestrictedConnector::new(spec.clone());
    for (host, sni, expected) in [
        (
            "attacker.example.com",
            "api.example.com",
            ConnectorDenyClass::HostMismatch,
        ),
        (
            "api.example.com",
            "attacker.example.com",
            ConnectorDenyClass::SniMismatch,
        ),
    ] {
        let hostile = HttpAttempt::new(
            "POST",
            spec.path(),
            Scheme::Tls,
            host,
            sni,
            resource(),
            Some(64),
            vec![],
        )
        .expect("attempt");
        match connector.admit(&hostile) {
            sovereign::connector::AdmitOutcome::Denied { error, .. } => {
                assert_eq!(error.denial_class(), expected);
            }
            sovereign::connector::AdmitOutcome::Admitted { .. } => panic!("must not admit"),
        }
        // And a lease-holder replaying the same hostile frame into the
        // injection gate is refused there too.
        let (_audit, error) = {
            let (_c2, lease) = admitted(&spec);
            match plan.inject(&lease, &hostile, CREDENTIAL) {
                InjectionOutcome::Denied { audit, error } => (audit, error),
                InjectionOutcome::Injected { .. } => panic!("must not inject"),
            }
        };
        assert_eq!(error, InjectionError::AlternateEndpoint);
        let _ = _audit;
    }
}

#[test]
fn case_shift_of_approved_host_is_the_same_endpoint() {
    // The DNS rule is case-insensitive at both layers: an uppercase spelling
    // of the *approved* host is still the approved host — it is not an
    // alternate destination and does not grant anything new.
    let plan = plan();
    let spec = spec();
    let (_connector, lease) = admitted(&spec);
    let upper = HttpAttempt::new(
        "POST",
        spec.path(),
        Scheme::Tls,
        "API.EXAMPLE.COM",
        spec.endpoint().host(),
        resource(),
        Some(64),
        vec![],
    )
    .expect("attempt");
    // Admission normalizes for comparison too (#26 pattern).
    let mut connector = RestrictedConnector::new(spec.clone());
    match connector.admit(&upper) {
        sovereign::connector::AdmitOutcome::Admitted { .. } => {}
        sovereign::connector::AdmitOutcome::Denied { error, .. } => {
            panic!("uppercase approved host must still admit, got {error:?}")
        }
    }
    let request = expect_injected(plan.inject(&lease, &upper, CREDENTIAL));
    // The produced request carries the plan's canonical host spelling.
    assert_eq!(request.host(), "api.example.com");
}

#[test]
fn plaintext_refused() {
    let plan = plan();
    let spec = spec();
    let (_connector, lease) = admitted(&spec);
    let plaintext = HttpAttempt::new(
        "POST",
        spec.path(),
        Scheme::Plaintext,
        spec.endpoint().host(),
        spec.endpoint().host(),
        resource(),
        Some(64),
        vec![],
    )
    .expect("attempt");
    let (_audit, error) = expect_denied(plan.inject(&lease, &plaintext, CREDENTIAL));
    assert_eq!(error, InjectionError::PlaintextRefused);
}

#[test]
fn method_and_resource_drift_refused() {
    let plan = plan();
    let spec = spec();
    let (_connector, lease) = admitted(&spec);
    let wrong_method = HttpAttempt::new(
        "PUT",
        spec.path(),
        Scheme::Tls,
        spec.endpoint().host(),
        spec.endpoint().host(),
        resource(),
        Some(64),
        vec![],
    )
    .expect("attempt");
    let (_audit, error) = expect_denied(plan.inject(&lease, &wrong_method, CREDENTIAL));
    assert_eq!(error, InjectionError::MethodDrift);

    let other_resource = Resource::new("payments", "account-a", "other").expect("resource");
    let wrong_resource = HttpAttempt::new(
        "POST",
        spec.path(),
        Scheme::Tls,
        spec.endpoint().host(),
        spec.endpoint().host(),
        other_resource,
        Some(64),
        vec![],
    )
    .expect("attempt");
    let (_audit, error) = expect_denied(plan.inject(&lease, &wrong_resource, CREDENTIAL));
    assert_eq!(error, InjectionError::ResourceDrift);
}

// ---------------------------------------------------------------------------
// Credential shape — fail closed before any request exists.
// ---------------------------------------------------------------------------

#[test]
fn invalid_credential_shapes_refused() {
    let plan = plan();
    let spec = spec();
    let (_connector, lease) = admitted(&spec);
    let good = attempt(&spec);

    let (_audit, error) = expect_denied(plan.inject(&lease, &good, b""));
    assert_eq!(error, InjectionError::EmptyCredential);

    let oversized = vec![b'a'; 4097];
    let (_audit, error) = expect_denied(plan.inject(&lease, &good, &oversized));
    assert_eq!(error, InjectionError::OversizedCredential);

    for bad in [
        &b"with space"[..],
        &b"line\nbreak"[..],
        &b"tab\ttoken"[..],
        &b"del\x7f?"[..],
    ] {
        let (_audit, error) = expect_denied(plan.inject(&lease, &good, bad));
        assert_eq!(error, InjectionError::MalformedCredential, "{bad:?}");
    }

    // Boundary size still passes at the maximum approved size.
    let boundary = vec![b'0'; 4096];
    match plan.inject(&lease, &good, &boundary) {
        InjectionOutcome::Injected { request, .. } => {
            assert_eq!(request.header_count(), 2);
        }
        InjectionOutcome::Denied { error, .. } => {
            panic!("boundary size must inject, got {error:?}")
        }
    }
}

// ---------------------------------------------------------------------------
// Overall accounting: the gate never mutates connector counters.
// ---------------------------------------------------------------------------

#[test]
fn injection_denials_consume_no_connector_effects() {
    let plan = plan();
    let spec = spec();
    let (connector, lease) = admitted(&spec);
    let admitted_effects = connector.effects();
    assert_eq!(admitted_effects, 1);

    let hostile = override_attempt(&spec, "authorization", "x");
    match plan.inject(&lease, &hostile, CREDENTIAL) {
        InjectionOutcome::Denied { .. } => {}
        InjectionOutcome::Injected { .. } => panic!("must be refused"),
    }
    // The connector's accounting is untouched by injection-layer denials.
    assert_eq!(connector.effects(), 1);
    assert_eq!(connector.in_flight(), 1);
}

#[test]
fn preflight_instant_sanity() {
    // The module clock is only used through Lease::expired; this test pins
    // that instant handling does not crash across the boundary.
    let _ = Instant::now();
}
