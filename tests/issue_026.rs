#![forbid(unsafe_code)]
//! Acceptance tests for issue #26: a restricted HTTP capability connector
//! (exact endpoint/method/path/resource with byte/time/concurrency bounds),
//! refusing redirects, CONNECT tunnels, Host/SNI disagreement, duplicate or
//! unsupported headers and unsupported semantics — before any dispatch.

use sovereign::authority::Resource;
use sovereign::connector::{
    ConnectorError, ConnectorOutcome, ConnectorSpec, CredentialRef, DenyClass, Endpoint,
    HttpAttempt, HttpMethod, RestrictedConnector, Scheme,
};
use std::time::Duration;

fn resource() -> Resource {
    Resource::new("payments", "account-a", "intents").expect("resource")
}

fn spec(
    status: u16,
    max_req: u64,
    max_resp: u64,
    timeout: Duration,
    max_concurrency: u32,
) -> ConnectorSpec {
    spec_with(
        "api.example.com",
        443,
        "/v1/records",
        HttpMethod::Post,
        status,
        max_req,
        max_resp,
        timeout,
        max_concurrency,
    )
}

#[allow(clippy::too_many_arguments)]
fn spec_with(
    host: &str,
    port: u16,
    path: &str,
    method: HttpMethod,
    status: u16,
    max_req: u64,
    max_resp: u64,
    timeout: Duration,
    max_concurrency: u32,
) -> ConnectorSpec {
    let credential = CredentialRef::new("cred:payments:read:token").expect("credential");
    let endpoint = Endpoint::new(host, port).expect("endpoint");
    ConnectorSpec::new(
        "payments",
        endpoint,
        method,
        path,
        resource(),
        status,
        max_req,
        max_resp,
        timeout,
        max_concurrency,
        credential,
    )
    .expect("spec")
}

fn default_spec() -> ConnectorSpec {
    spec(200, 1024, 2048, Duration::from_millis(200), 2)
}

fn attempt(spec: &ConnectorSpec) -> HttpAttempt {
    HttpAttempt::new(
        "POST",
        spec.path(),
        Scheme::Tls,
        spec.endpoint().host(),
        spec.endpoint().host(),
        resource(),
        Some(64),
        vec![],
    )
    .expect("attempt")
}

fn ok_response(body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/json\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

fn response_status(status: u16, reason: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\n\r\n",
        status,
        reason,
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

fn admit(
    connector: &mut RestrictedConnector,
    attempt: &HttpAttempt,
) -> sovereign::connector::Lease {
    match connector.admit(attempt) {
        sovereign::connector::AdmitOutcome::Admitted { lease, .. } => lease,
        sovereign::connector::AdmitOutcome::Denied { audit, error } => {
            panic!("expected admission, got {error:?} audit={audit:?}")
        }
    }
}

fn deny(
    outcome: sovereign::connector::AdmitOutcome,
) -> (sovereign::connector::ConnectorAudit, ConnectorError) {
    match outcome {
        sovereign::connector::AdmitOutcome::Denied { audit, error } => (audit, error),
        sovereign::connector::AdmitOutcome::Admitted { .. } => panic!("expected denial"),
    }
}

fn complete(
    connector: &mut RestrictedConnector,
    lease: sovereign::connector::Lease,
    response: &[u8],
) -> sovereign::connector::CompletionOutcome {
    connector.complete(lease, response)
}

// ---------------------------------------------------------------------------
// Spec construction (host-side approval) — fail closed.
// ---------------------------------------------------------------------------

#[test]
fn spec_construction_rejects_invalid_values() {
    // Hostname validation: IP literals, IPv6, trailing dot, empty labels,
    // localhost.
    for host in [
        "127.0.0.1",
        "::1",
        "api.example.com.",
        "api..example.com",
        "localhost",
        "localhost.localdomain",
        "api.example.com.", // trailing dot again — deliberately explicit
        "invalid_hostname", // invalid character
    ] {
        assert!(
            Endpoint::new(host, 443).is_err(),
            "host {host} must not be a valid endpoint"
        );
    }
    // Numeric-only label.
    assert!(Endpoint::new("10.0.0.1.com", 443).is_err());
    // Valid hostname lowercases.
    assert_eq!(
        Endpoint::new("API.Example.com", 8443)
            .expect("endpoint")
            .host(),
        "api.example.com"
    );

    // Port zero is meaningless.
    assert!(Endpoint::new("api.example.com", 0).is_err());

    // Redirect status denied at construction.
    for status in [301u16, 302, 308, 199u16, 600u16] {
        let cred = CredentialRef::new("cred:payments:read:token").expect("credential");
        let endpoint = Endpoint::new("api.example.com", 443).expect("endpoint");
        assert!(
            ConnectorSpec::new(
                "payments",
                endpoint,
                HttpMethod::Post,
                "/v1/records",
                resource(),
                status,
                1024,
                2048,
                Duration::from_millis(200),
                2,
                cred,
            )
            .is_err(),
            "status {status} must not construct a spec"
        );
    }

    // Bad service/name/path values and non-positive limits.
    for (service, path) in [
        ("bad service!", "/v1/records"),
        ("payments", ""),
        ("payments", "no-leading-slash"),
        ("payments", "//records"),
        ("payments", "/v1/records?x=1"),
        ("payments", "/v1/records/"),
        ("payments", "/v1/records%2e%2e"),
        ("payments", "/v1/../secrets"),
        ("payments", "/v1/./records"),
    ] {
        let cred = CredentialRef::new("cred:payments:read:token").expect("credential");
        let endpoint = Endpoint::new("api.example.com", 443).expect("endpoint");
        assert!(
            ConnectorSpec::new(
                service,
                endpoint,
                HttpMethod::Post,
                path,
                resource(),
                200,
                1024,
                2048,
                Duration::from_millis(200),
                2,
                cred,
            )
            .is_err(),
            "service/path ({service}, {path}) must not construct a spec"
        );
    }

    // Non-positive bounds.
    for (max_req, max_resp, timeout_ms, max_concurrency) in [
        (0u64, 2048u64, 200u64, 2u32),
        (1024u64, 0u64, 200u64, 2u32),
        (1024u64, 2048u64, 0u64, 2u32),
        (1024u64, 2048u64, 200u64, 0u32),
    ] {
        let cred = CredentialRef::new("cred:payments:read:token").expect("credential");
        let endpoint = Endpoint::new("api.example.com", 443).expect("endpoint");
        assert!(
            ConnectorSpec::new(
                "payments",
                endpoint,
                HttpMethod::Post,
                "/v1/records",
                resource(),
                200,
                max_req,
                max_resp,
                Duration::from_millis(timeout_ms),
                max_concurrency,
                cred,
            )
            .is_err(),
            "non-positive bounds must not construct a spec"
        );
    }

    // Credential reference: no whitespace, no CRLF.
    assert!(CredentialRef::new("").is_err());
    assert!(CredentialRef::new("cred with space").is_err());
    assert!(CredentialRef::new("cred\nwith-newline").is_err());
}

#[test]
fn spec_digest_binds_spec_and_never_leaks_credential() {
    let a = default_spec();
    let b = default_spec();
    assert_eq!(a.digest(), b.digest());

    // Rebuild with another path.
    let endpoint = Endpoint::new("api.example.com", 443).expect("endpoint");
    let credential = CredentialRef::new("cred:payments:read:token").expect("credential");
    let b_changed = ConnectorSpec::new(
        "payments",
        endpoint,
        HttpMethod::Post,
        "/v1/other",
        resource(),
        200,
        1024,
        2048,
        Duration::from_millis(200),
        2,
        credential,
    )
    .expect("spec");
    assert_ne!(a.digest(), b_changed.digest());

    // The digest must not contain the credential ref or its secret material.
    for digest in [a.digest(), b_changed.digest()] {
        assert!(!digest.contains("cred"));
        assert!(!digest.contains("read:token"));
        assert_eq!(digest.len(), 64); // sha256 hex
    }
}

// ---------------------------------------------------------------------------
// Exact-match admission (the allowed case).
// ---------------------------------------------------------------------------

#[test]
fn exact_match_admits_then_completes() {
    let spec = default_spec();
    let mut connector = RestrictedConnector::new(spec.clone());
    let lease = admit(&mut connector, &attempt(&spec));
    assert_eq!(connector.effects(), 1);
    assert_eq!(connector.in_flight(), 1);

    let audit = match complete(&mut connector, lease, &ok_response(b"payload-body")) {
        sovereign::connector::CompletionOutcome::Completed { audit } => audit,
        other => panic!("expected completion, got {other:?}"),
    };
    assert_eq!(audit.decision(), sovereign::connector::AuditDecision::Allow);
    assert_eq!(audit.reason(), DenyClass::Permitted);
    assert_eq!(audit.outcome(), ConnectorOutcome::Completed);
    assert_eq!(connector.effects(), 1);
    assert_eq!(connector.in_flight(), 0);
}

#[test]
fn exact_match_admits_with_mixed_case_host_and_sni() {
    let spec = default_spec();
    let mut connector = RestrictedConnector::new(spec.clone());
    let raw_attempt = HttpAttempt::new(
        "POST",
        spec.path(),
        Scheme::Tls,
        "API.Example.COM",
        "Api.Example.Com",
        resource(),
        Some(64),
        vec![],
    )
    .expect("attempt");
    let lease = admit(&mut connector, &raw_attempt);
    let audit = match complete(&mut connector, lease, &ok_response(b"ok")) {
        sovereign::connector::CompletionOutcome::Completed { audit } => audit,
        other => panic!("expected completion, got {other:?}"),
    };
    assert_eq!(audit.outcome(), ConnectorOutcome::Completed);
}

#[test]
fn spec_with_non_200_status_admits_exact_matching_response() {
    let spec = spec(201, 1024, 2048, Duration::from_millis(500), 2);
    let mut connector = RestrictedConnector::new(spec.clone());
    let lease = admit(&mut connector, &attempt(&spec));
    let body = b"created";
    let response = response_status(201, "Created", body);
    let outcome = complete(&mut connector, lease, &response);
    assert!(matches!(
        outcome,
        sovereign::connector::CompletionOutcome::Completed { .. }
    ));
}

#[test]
fn happy_path_audit_is_redacted() {
    let spec = default_spec();
    let mut connector = RestrictedConnector::new(spec.clone());
    let lease = admit(&mut connector, &attempt(&spec));
    let audit = match complete(&mut connector, lease, &ok_response(b"abc")) {
        sovereign::connector::CompletionOutcome::Completed { audit } => audit,
        other => panic!("expected completion, got {other:?}"),
    };
    let summary = audit.redacted_summary();
    assert!(summary.contains("service=payments"));
    assert!(summary.contains("endpoint=api.example.com:443"));
    assert!(summary.contains("method=POST"));
    assert!(summary.contains("path=/v1/records"));
    assert!(summary.contains("resource=payments/account-a/intents"));
    assert!(summary.contains("spec_digest="));
    assert!(summary.contains("injection=host-side, at dispatch, for the approved endpoint only"));

    // Redacted: no credential bytes, no ref, no payload, no guest-supplied data.
    assert!(!summary.contains("cred:payments:read:token"));
    assert!(!summary.contains("abc"));
    assert!(!summary.contains("payload"));
    assert!(!summary.contains("secret"));
    assert_eq!(
        audit.injection_location(),
        "host-side, at dispatch, for the approved endpoint only"
    );
}

// ---------------------------------------------------------------------------
// Admission refusals.
// ---------------------------------------------------------------------------

#[test]
fn method_mismatch_and_connect_tunnel_are_denied() {
    let spec = default_spec();

    // Wrong method.
    let mut connector = RestrictedConnector::new(spec.clone());
    let wrong = HttpAttempt::new(
        "PUT",
        "/v1/records",
        Scheme::Tls,
        "api.example.com",
        "api.example.com",
        resource(),
        Some(64),
        vec![],
    )
    .expect("attempt");
    let (audit, error) = deny(connector.admit(&wrong));
    assert_eq!(error, ConnectorError::MethodMismatch);
    assert_eq!(audit.reason(), DenyClass::MethodMismatch);
    assert_eq!(connector.effects(), 0);

    // CONNECT tunnel — never admitted regardless of spec.
    let mut connector = RestrictedConnector::new(spec.clone());
    let connect = HttpAttempt::new(
        "CONNECT",
        "/v1/records",
        Scheme::Tls,
        "api.example.com",
        "api.example.com",
        resource(),
        Some(64),
        vec![],
    )
    .expect("attempt");
    let (audit, error) = deny(connector.admit(&connect));
    assert_eq!(error, ConnectorError::ConnectTunnelRejected);
    assert_eq!(audit.reason(), DenyClass::ConnectTunnelRejected);
    assert_eq!(connector.effects(), 0);

    // Unknown method.
    let mut connector = RestrictedConnector::new(spec.clone());
    let unknown = HttpAttempt::new(
        "TRACE",
        "/v1/records",
        Scheme::Tls,
        "api.example.com",
        "api.example.com",
        resource(),
        Some(64),
        vec![],
    )
    .expect("attempt");
    let (_, error) = deny(connector.admit(&unknown));
    assert_eq!(error, ConnectorError::MethodMismatch);

    // Case-sensitive method (not folded).
    let mut connector = RestrictedConnector::new(spec.clone());
    let lower = HttpAttempt::new(
        "post",
        "/v1/records",
        Scheme::Tls,
        "api.example.com",
        "api.example.com",
        resource(),
        Some(64),
        vec![],
    )
    .expect("attempt");
    let (_, error) = deny(connector.admit(&lower));
    assert_eq!(error, ConnectorError::MethodMismatch);
}

#[test]
fn plaintext_scheme_is_denied() {
    let spec = default_spec();
    let mut connector = RestrictedConnector::new(spec.clone());
    let plain = HttpAttempt::new(
        "POST",
        "/v1/records",
        Scheme::Plaintext,
        "api.example.com",
        "api.example.com",
        resource(),
        Some(64),
        vec![],
    )
    .expect("attempt");
    let (audit, error) = deny(connector.admit(&plain));
    assert_eq!(error, ConnectorError::UnsupportedScheme);
    assert_eq!(audit.reason(), DenyClass::UnsupportedScheme);
    assert_eq!(connector.effects(), 0);
}

#[test]
fn absolute_form_target_is_denied() {
    let spec = default_spec();
    let mut connector = RestrictedConnector::new(spec.clone());
    let absolute = HttpAttempt::new(
        "POST",
        "https://api.example.com/v1/records",
        Scheme::Tls,
        "api.example.com",
        "api.example.com",
        resource(),
        Some(64),
        vec![],
    )
    .expect("attempt");
    let (_, error) = deny(connector.admit(&absolute));
    assert_eq!(error, ConnectorError::AbsoluteFormTarget);
}

#[test]
fn malformed_target_is_denied() {
    let spec = default_spec();
    for target in [
        "/v1/records?x=1",      // query
        "/v1/records%2e%2e/",   // percent-encoding
        "//v1/records",         // double slash
        "/v1/records/",         // trailing slash
        "/v1/../secrets",       // dot segments
        "/v1/./records",        // dot segment
        "v1/records",           // missing leading slash
        "/v1/records\nEvil: 1", // control byte
        "/v1/records\x01",      // control byte
    ] {
        let mut connector = RestrictedConnector::new(spec.clone());
        let attempt = HttpAttempt::new(
            "POST",
            target,
            Scheme::Tls,
            "api.example.com",
            "api.example.com",
            resource(),
            Some(64),
            vec![],
        )
        .expect("attempt");
        let (_, error) = deny(connector.admit(&attempt));
        assert_eq!(
            error,
            ConnectorError::InvalidTarget,
            "target {target:?} must be rejected as malformed"
        );
        assert_eq!(connector.effects(), 0);
    }
}

#[test]
fn path_mismatch_is_denied() {
    let spec = default_spec();
    for (target, reason) in [
        ("/v1/other", DenyClass::PathMismatch),
        ("/V1/records", DenyClass::PathMismatch), // case-sensitive
        ("/v1/records/v1/records", DenyClass::PathMismatch),
    ] {
        let mut connector = RestrictedConnector::new(spec.clone());
        let attempt = HttpAttempt::new(
            "POST",
            target,
            Scheme::Tls,
            "api.example.com",
            "api.example.com",
            resource(),
            Some(64),
            vec![],
        )
        .expect("attempt");
        let (audit, error) = deny(connector.admit(&attempt));
        assert_eq!(
            error,
            ConnectorError::PathMismatch,
            "target {target:?} must deny"
        );
        assert_eq!(audit.reason(), reason);
        assert_eq!(connector.effects(), 0);
    }
}

#[test]
fn host_and_sni_mismatch_is_denied() {
    let spec = default_spec();

    // Host ≠ approved endpoint.
    let mut connector = RestrictedConnector::new(spec.clone());
    let wrong_host = HttpAttempt::new(
        "POST",
        "/v1/records",
        Scheme::Tls,
        "other.example.com",
        "api.example.com",
        resource(),
        Some(64),
        vec![],
    )
    .expect("attempt");
    let (audit, error) = deny(connector.admit(&wrong_host));
    assert_eq!(error, ConnectorError::HostMismatch);
    assert_eq!(audit.reason(), DenyClass::HostMismatch);

    // Host equals approved, SNI differs — SNI denial (Host/SNI disagreement).
    let mut connector = RestrictedConnector::new(spec.clone());
    let wrong_sni = HttpAttempt::new(
        "POST",
        "/v1/records",
        Scheme::Tls,
        "api.example.com",
        "other.example.com",
        resource(),
        Some(64),
        vec![],
    )
    .expect("attempt");
    let (audit, error) = deny(connector.admit(&wrong_sni));
    assert_eq!(error, ConnectorError::SniMismatch);
    assert_eq!(audit.reason(), DenyClass::SniMismatch);

    // Trailing-dot host spelling (never compared with a trailing dot).
    let mut connector = RestrictedConnector::new(spec.clone());
    let trailing = HttpAttempt::new(
        "POST",
        "/v1/records",
        Scheme::Tls,
        "api.example.com.",
        "api.example.com",
        resource(),
        Some(64),
        vec![],
    )
    .expect("attempt");
    let (_, error) = deny(connector.admit(&trailing));
    assert_eq!(error, ConnectorError::HostMismatch);

    assert_eq!(connector.effects(), 0);
}

#[test]
fn resource_mismatch_is_denied() {
    let spec = default_spec();
    let wrong = Resource::new("other", "account-a", "intents").expect("resource");
    let mut connector = RestrictedConnector::new(spec.clone());
    let attempt = HttpAttempt::new(
        "POST",
        "/v1/records",
        Scheme::Tls,
        "api.example.com",
        "api.example.com",
        wrong,
        Some(64),
        vec![],
    )
    .expect("attempt");
    let (audit, error) = deny(connector.admit(&attempt));
    assert_eq!(error, ConnectorError::ResourceMismatch);
    assert_eq!(audit.reason(), DenyClass::ResourceMismatch);
    assert_eq!(connector.effects(), 0);
}

#[test]
fn request_body_bound_is_enforced() {
    let spec = default_spec();
    let mut connector = RestrictedConnector::new(spec.clone());
    let attempt = HttpAttempt::new(
        "POST",
        "/v1/records",
        Scheme::Tls,
        "api.example.com",
        "api.example.com",
        resource(),
        Some(2048),
        vec![], // exceeds the 1024 spec bound
    )
    .expect("attempt");
    let (audit, error) = deny(connector.admit(&attempt));
    assert_eq!(error, ConnectorError::BodyTooLarge);
    assert_eq!(audit.reason(), DenyClass::BodyTooLarge);
    assert_eq!(connector.effects(), 0);
}

#[test]
fn duplicate_headers_are_denied() {
    let spec = default_spec();
    let mut connector = RestrictedConnector::new(spec.clone());
    let attempt = HttpAttempt::new(
        "POST",
        "/v1/records",
        Scheme::Tls,
        "api.example.com",
        "api.example.com",
        resource(),
        Some(64),
        vec![
            ("Accept".to_owned(), "application/json".to_owned()),
            ("ACCEPT".to_owned(), "text/html".to_owned()),
        ],
    )
    .expect("attempt");
    let (audit, error) = deny(connector.admit(&attempt));
    assert_eq!(error, ConnectorError::DuplicateHeaders);
    assert_eq!(audit.reason(), DenyClass::DuplicateHeaders);
    assert_eq!(connector.effects(), 0);
}

#[test]
fn unknown_headers_are_denied() {
    let spec = default_spec();
    for (name, value) in [
        ("Transfer-Encoding", "chunked"),
        ("Authorization", "Bearer abc"),
        ("Upgrade", "h2c"),
        ("Cookie", "session=abc"),
        ("Host", "evil.com"), // host is separately validated; never forwardable
    ] {
        let mut connector = RestrictedConnector::new(spec.clone());
        let attempt = HttpAttempt::new(
            "POST",
            "/v1/records",
            Scheme::Tls,
            "api.example.com",
            "api.example.com",
            resource(),
            Some(64),
            vec![(name.to_owned(), value.to_owned())],
        )
        .expect("attempt");
        let (_, error) = deny(connector.admit(&attempt));
        assert_eq!(
            error,
            ConnectorError::UnsupportedHeaders,
            "header {name} must be denied"
        );
    }
}

#[test]
fn malformed_header_values_are_denied() {
    let spec = default_spec();
    for (name, value) in [
        ("Accept", "application/json\r\nEvil: 1"), // CRLF injection
        ("Accept", ""),                            // empty
        ("Accept", "application/json\x01"),        // control byte
        ("Accept", &"a".repeat(300)),              // over the 256-byte bound
        ("Bad Name!", "x"),                        // invalid name shape
    ] {
        let mut connector = RestrictedConnector::new(spec.clone());
        let attempt = HttpAttempt::new(
            "POST",
            "/v1/records",
            Scheme::Tls,
            "api.example.com",
            "api.example.com",
            resource(),
            Some(64),
            vec![(name.to_owned(), value.to_owned())],
        )
        .expect("attempt");
        let (_, error) = deny(connector.admit(&attempt));
        assert_eq!(
            error,
            ConnectorError::InvalidHeaderValue,
            "header ({name}, {value:?}) must be denied"
        );
    }
}

#[test]
fn concurrency_bound_is_enforced() {
    let spec = spec(200, 1024, 2048, Duration::from_millis(5000), 2);
    let mut connector = RestrictedConnector::new(spec.clone());

    let lease_a = admit(&mut connector, &attempt(&spec));
    let lease_b = admit(&mut connector, &attempt(&spec));
    assert_eq!(connector.in_flight(), 2);
    assert_eq!(connector.effects(), 2);

    // The third attempt must not dispatch.
    let (audit, error) = deny(connector.admit(&attempt(&spec)));
    assert_eq!(error, ConnectorError::ConcurrencyExceeded);
    assert_eq!(audit.reason(), DenyClass::ConcurrencyExceeded);
    assert_eq!(connector.effects(), 2);

    // Completing a lease frees the slot: a fourth attempt is admitted.
    let _ = complete(&mut connector, lease_a, &ok_response(b"a"));
    assert_eq!(connector.in_flight(), 1);
    let lease_d = admit(&mut connector, &attempt(&spec));
    assert_eq!(connector.in_flight(), 2);
    assert_eq!(connector.effects(), 3);

    let _ = complete(&mut connector, lease_b, &ok_response(b"b"));
    let _ = complete(&mut connector, lease_d, &ok_response(b"d"));
    assert_eq!(connector.in_flight(), 0);
}

#[test]
fn time_bound_is_enforced() {
    let spec = spec(200, 1024, 2048, Duration::from_millis(20), 1);
    let mut connector = RestrictedConnector::new(spec.clone());

    let lease = admit(&mut connector, &attempt(&spec));
    std::thread::sleep(Duration::from_millis(80));
    let outcome = complete(&mut connector, lease, &ok_response(b"late"));
    assert!(
        matches!(
            outcome,
            sovereign::connector::CompletionOutcome::TimedOut { .. }
        ),
        "expected timeout, got {outcome:?}"
    );
    assert_eq!(connector.in_flight(), 0);
    // The dispatch did happen at admission — one effect, no further ones.
    assert_eq!(connector.effects(), 1);
}

// ---------------------------------------------------------------------------
// Response validation (hostile upstream).
// ---------------------------------------------------------------------------

#[test]
fn redirect_escape_is_rejected() {
    let spec = default_spec();

    // (3xx with a Location header — classic escape.)
    let mut connector = RestrictedConnector::new(spec.clone());
    let lease = admit(&mut connector, &attempt(&spec));
    let response =
        b"HTTP/1.1 302 Found\r\nLocation: https://evil.example.com/\r\nContent-Length: 0\r\n\r\n";
    let outcome = complete(&mut connector, lease, response);
    assert!(
        matches!(
            outcome,
            sovereign::connector::CompletionOutcome::Rejected { .. }
        ),
        "expected redirect denial, got {outcome:?}"
    );
    let (_, error) = match outcome {
        sovereign::connector::CompletionOutcome::Rejected { error, .. } => ("redirect", error),
        other => panic!("expected rejection, got {other:?}"),
    };
    assert_eq!(error, ConnectorError::RedirectEscape);

    // (3xx without a Location header — still refused.)
    let mut connector = RestrictedConnector::new(spec.clone());
    let lease = admit(&mut connector, &attempt(&spec));
    let response = b"HTTP/1.1 300 Multiple Choices\r\nContent-Length: 0\r\n\r\n";
    let outcome = complete(&mut connector, lease, response);
    let (_, error) = match outcome {
        sovereign::connector::CompletionOutcome::Rejected { error, .. } => ("redirect", error),
        other => panic!("expected rejection, got {other:?}"),
    };
    assert_eq!(error, ConnectorError::RedirectEscape);
    assert!(connector.in_flight() == 0);
}

#[test]
fn response_status_mismatch_is_rejected() {
    let spec = default_spec();
    let mut connector = RestrictedConnector::new(spec.clone());
    let lease = admit(&mut connector, &attempt(&spec));
    let response = response_status(201, "Created", b"x");
    let outcome = complete(&mut connector, lease, &response);
    assert!(
        matches!(
            outcome,
            sovereign::connector::CompletionOutcome::Rejected { .. }
        ),
        "expected status denial, got {outcome:?}"
    );
    let (_, error) = match outcome {
        sovereign::connector::CompletionOutcome::Rejected { error, .. } => ("status", error),
        other => panic!("expected rejection, got {other:?}"),
    };
    assert_eq!(error, ConnectorError::ResponseStatusMismatch);
}

#[test]
fn response_duplicate_headers_are_rejected() {
    let spec = default_spec();
    let mut connector = RestrictedConnector::new(spec.clone());
    let lease = admit(&mut connector, &attempt(&spec));
    let body = b"dup-body";
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Length: {}\r\n\r\n",
        body.len(),
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body);
    let outcome = complete(&mut connector, lease, &response);
    assert!(
        matches!(
            outcome,
            sovereign::connector::CompletionOutcome::Rejected { .. }
        ),
        "expected duplicate denial, got {outcome:?}"
    );
    let (_, error) = match outcome {
        sovereign::connector::CompletionOutcome::Rejected { error, .. } => ("dup", error),
        other => panic!("expected rejection, got {other:?}"),
    };
    assert_eq!(error, ConnectorError::DuplicateResponseHeaders);
}

#[test]
fn response_unsupported_headers_are_rejected() {
    let spec = default_spec();
    for header in [
        "Transfer-Encoding: chunked\r\n",
        "Upgrade: h2c\r\n",
        "Connection: close\r\n",
        "Foo: bar\r\n",
    ] {
        let mut connector = RestrictedConnector::new(spec.clone());
        let lease = admit(&mut connector, &attempt(&spec));
        let body = b"payload-body";
        let mut response = format!(
            "HTTP/1.1 200 OK\r\n{header}Content-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(body);
        let outcome = complete(&mut connector, lease, &response);
        assert!(
            matches!(
                outcome,
                sovereign::connector::CompletionOutcome::Rejected { .. }
            ),
            "expected header denial for {header:?}, got {outcome:?}"
        );
        let (_, error) = match outcome {
            sovereign::connector::CompletionOutcome::Rejected { error, .. } => ("hdr", error),
            other => panic!("expected rejection, got {other:?}"),
        };
        assert_eq!(
            error,
            ConnectorError::UnsupportedResponseHeaders,
            "header {header:?} must be denied"
        );
    }
}

#[test]
fn response_body_bound_is_enforced() {
    let spec = default_spec();
    let mut connector = RestrictedConnector::new(spec.clone());
    let lease = admit(&mut connector, &attempt(&spec));
    let big_body = vec![b'x'; 2049]; // over the 2048 spec bound
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
        big_body.len()
    )
    .into_bytes();
    response.extend_from_slice(&big_body);
    let outcome = complete(&mut connector, lease, &response);
    assert!(
        matches!(
            outcome,
            sovereign::connector::CompletionOutcome::Rejected { .. }
        ),
        "expected size denial, got {outcome:?}"
    );
    let (_, error) = match outcome {
        sovereign::connector::CompletionOutcome::Rejected { error, .. } => ("size", error),
        other => panic!("expected rejection, got {other:?}"),
    };
    assert_eq!(error, ConnectorError::ResponseTooLarge);
}

#[test]
fn response_mismatched_content_length_is_rejected() {
    let spec = default_spec();
    let mut connector = RestrictedConnector::new(spec.clone());
    let lease = admit(&mut connector, &attempt(&spec));
    // Content-length claims 5, body carries 2 bytes.
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhi";
    let outcome = complete(&mut connector, lease, response);
    assert!(
        matches!(
            outcome,
            sovereign::connector::CompletionOutcome::Rejected { .. }
        ),
        "expected mismatch denial, got {outcome:?}"
    );
    let (_, error) = match outcome {
        sovereign::connector::CompletionOutcome::Rejected { error, .. } => ("mismatch", error),
        other => panic!("expected rejection, got {other:?}"),
    };
    assert_eq!(error, ConnectorError::InvalidResponse);
}

#[test]
fn response_trailing_bytes_are_rejected() {
    let spec = default_spec();
    let mut connector = RestrictedConnector::new(spec.clone());
    let lease = admit(&mut connector, &attempt(&spec));
    // Content-length claims 5 but 9 body bytes follow — trailing junk.
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabcdefghi";
    let outcome = complete(&mut connector, lease, response);
    assert!(
        matches!(
            outcome,
            sovereign::connector::CompletionOutcome::Rejected { .. }
        ),
        "expected trailing-bytes denial, got {outcome:?}"
    );
    let (_, error) = match outcome {
        sovereign::connector::CompletionOutcome::Rejected { error, .. } => ("trailing", error),
        other => panic!("expected rejection, got {other:?}"),
    };
    assert_eq!(error, ConnectorError::InvalidResponse);
}

#[test]
fn response_missing_content_length_is_rejected() {
    let spec = default_spec();
    let mut connector = RestrictedConnector::new(spec.clone());
    let lease = admit(&mut connector, &attempt(&spec));
    let response = b"HTTP/1.1 200 OK\r\n\r\n";
    let outcome = complete(&mut connector, lease, response);
    assert!(
        matches!(
            outcome,
            sovereign::connector::CompletionOutcome::Rejected { .. }
        ),
        "expected missing-length denial, got {outcome:?}"
    );
    let (_, error) = match outcome {
        sovereign::connector::CompletionOutcome::Rejected { error, .. } => ("missing", error),
        other => panic!("expected rejection, got {other:?}"),
    };
    assert_eq!(error, ConnectorError::InvalidResponse);
}

#[test]
fn response_content_type_parameters_are_allowed_as_long_as_media_type_matches() {
    let spec = default_spec();
    let mut connector = RestrictedConnector::new(spec.clone());
    let lease = admit(&mut connector, &attempt(&spec));
    let body = b"payload-body";
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/json; charset=utf-8\r\n\r\n",
        body.len()
    )
    .into_bytes();
    let mut resp = response;
    resp.extend_from_slice(body);
    let outcome = complete(&mut connector, lease, &resp);
    assert!(
        matches!(
            outcome,
            sovereign::connector::CompletionOutcome::Completed { .. }
        ),
        "expected completion, got {outcome:?}"
    );
}

#[test]
fn response_content_type_unknown_media_type_is_rejected_even_with_parameters() {
    let spec = default_spec();
    let mut connector = RestrictedConnector::new(spec.clone());
    let lease = admit(&mut connector, &attempt(&spec));
    let body = b"payload-body";
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/html; charset=utf-8\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body);
    let outcome = complete(&mut connector, lease, &response);
    let (_, error) = match outcome {
        sovereign::connector::CompletionOutcome::Rejected { error, .. } => ("type", error),
        other => panic!("expected rejection, got {other:?}"),
    };
    assert_eq!(error, ConnectorError::UnsupportedResponseHeaders);
}

#[test]
fn response_content_type_empty_media_type_is_rejected() {
    let spec = default_spec();
    let mut connector = RestrictedConnector::new(spec.clone());
    let lease = admit(&mut connector, &attempt(&spec));
    let body = b"payload-body";
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: ; charset=utf-8\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body);
    let outcome = complete(&mut connector, lease, &response);
    let (_, error) = match outcome {
        sovereign::connector::CompletionOutcome::Rejected { error, .. } => ("type", error),
        other => panic!("expected rejection, got {other:?}"),
    };
    assert_eq!(error, ConnectorError::UnsupportedResponseHeaders);
}

#[test]
fn unparseable_response_is_rejected() {
    let spec = default_spec();
    let mut connector = RestrictedConnector::new(spec.clone());
    let lease = admit(&mut connector, &attempt(&spec));
    let outcome = complete(&mut connector, lease, b"this is not an HTTP response");
    assert!(
        matches!(
            outcome,
            sovereign::connector::CompletionOutcome::Rejected { .. }
        ),
        "expected unparseable denial, got {outcome:?}"
    );
    let (_, error) = match outcome {
        sovereign::connector::CompletionOutcome::Rejected { error, .. } => ("syntax", error),
        other => panic!("expected rejection, got {other:?}"),
    };
    assert_eq!(error, ConnectorError::InvalidResponse);
}

#[test]
fn unsupported_content_type_is_rejected() {
    let spec = default_spec();
    let mut connector = RestrictedConnector::new(spec.clone());
    let lease = admit(&mut connector, &attempt(&spec));
    let body = b"payload";
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/html\r\n\r\n{}",
        body.len(),
        std::str::from_utf8(body).unwrap()
    );
    let outcome = complete(&mut connector, lease, response.as_bytes());
    assert!(
        matches!(
            outcome,
            sovereign::connector::CompletionOutcome::Rejected { .. }
        ),
        "expected content-type denial, got {outcome:?}"
    );
    let (_, error) = match outcome {
        sovereign::connector::CompletionOutcome::Rejected { error, .. } => ("type", error),
        other => panic!("expected rejection, got {other:?}"),
    };
    assert_eq!(error, ConnectorError::UnsupportedResponseHeaders);
}

#[test]
fn response_rejected_does_not_add_effects() {
    let spec = default_spec();
    let mut connector = RestrictedConnector::new(spec.clone());
    let lease = admit(&mut connector, &attempt(&spec));
    let effects_before = connector.effects();
    let outcome = complete(
        &mut connector,
        lease,
        b"HTTP/1.1 302 Found\r\nLocation: https://evil.example.com/\r\nContent-Length: 0\r\n\r\n",
    );
    assert!(matches!(
        outcome,
        sovereign::connector::CompletionOutcome::Rejected { .. }
    ));
    assert_eq!(connector.effects(), effects_before);
    assert_eq!(connector.in_flight(), 0);
}

#[test]
fn audit_is_redacted_for_denial_paths() {
    let spec = default_spec();
    let mut connector = RestrictedConnector::new(spec.clone());
    let wrong = HttpAttempt::new(
        "PUT",
        "/v1/records",
        Scheme::Tls,
        "api.example.com",
        "api.example.com",
        resource(),
        Some(64),
        vec![],
    )
    .expect("attempt");
    let (audit, error) = deny(connector.admit(&wrong));
    assert_eq!(error, ConnectorError::MethodMismatch);
    let summary = audit.redacted_summary();
    assert!(!summary.contains("cred:payments:read:token"));
    assert!(!summary.contains("PUT")); // the attempt's method never leaks
    assert_eq!(audit.outcome(), ConnectorOutcome::NoSideEffect);
    assert_eq!(audit.decision(), sovereign::connector::AuditDecision::Deny);
}
