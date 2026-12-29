#![forbid(unsafe_code)]
//! Issue #358: outbound credential-pattern blocking.
//! Pure scanner tests plus connector-admission wiring.

use sovereign::authority::Resource;
use sovereign::connector::{
    ConnectorOutcome, ConnectorSpec, CredentialRef, DenyClass, Endpoint, HttpAttempt, HttpMethod,
    RestrictedConnector, Scheme,
};
use sovereign::secret_egress::{SecretClass, scan_body, scan_headers, scan_value};
use std::time::Duration;

fn resource() -> Resource {
    Resource::new("payments", "account-a", "records").expect("resource")
}

fn spec() -> ConnectorSpec {
    let credential = CredentialRef::new("cred:payments:read:token").expect("credential");
    let endpoint = Endpoint::new("api.example.com", 443).expect("endpoint");
    ConnectorSpec::new(
        "payments",
        endpoint,
        HttpMethod::Post,
        "/v1/records",
        resource(),
        200,
        1024,
        2048,
        Duration::from_millis(200),
        2,
        credential,
    )
    .expect("spec")
}

fn attempt_with_headers(headers: Vec<(String, String)>) -> HttpAttempt {
    let spec = spec();
    HttpAttempt::new(
        "POST",
        spec.path(),
        Scheme::Tls,
        spec.endpoint().host(),
        spec.endpoint().host(),
        resource(),
        Some(64),
        headers,
    )
    .expect("attempt")
}

// ── Pure scanner ────────────────────────────────────────────────

#[test]
fn detects_jwt_shaped_values() {
    let token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJwd3JpdHJhaW4ifQ.signature_part-0123456789";
    assert_eq!(scan_value(token), Some(SecretClass::Jwt));
    // Short/ordinary dotted strings are NOT JWTs (the shape refuses).
    assert_eq!(scan_value("a.b.c"), None);
}

#[test]
fn detects_bearer_and_basic_auth() {
    assert_eq!(
        scan_value("Bearer abcdefghijklmnop"),
        Some(SecretClass::Bearer)
    );
    assert_eq!(
        scan_value("bearer abcdefghijklmnopqrstuvwxyz"),
        Some(SecretClass::Bearer)
    );
    assert_eq!(
        scan_value("token abcdefghijklmnop"),
        Some(SecretClass::Bearer)
    );
    assert_eq!(
        scan_value("Basic dXNlcm5hbWU6cGFzc3dvcmQ="),
        Some(SecretClass::BasicAuth)
    );
    // A plain token label is not enough.
    assert_eq!(scan_value("Bearer"), None);
}

#[test]
fn detects_known_api_key_prefixes() {
    for (value, class) in [
        ("sk-abcdefghijklmnop", SecretClass::ApiKey),
        ("AKIA1234567890ABCDEF", SecretClass::ApiKey),
        ("ghp_abcdefghijklmnop", SecretClass::ApiKey),
        ("gho_abcdefghijklmnop", SecretClass::ApiKey),
        ("xoxb-1234567890abcd", SecretClass::ApiKey),
        ("ya29.abcdefghijklmnop", SecretClass::ApiKey),
        ("AIzaSyabcdefghijklmnop", SecretClass::ApiKey),
        ("hf_abcdefghijklmnop", SecretClass::ApiKey),
    ] {
        assert_eq!(scan_value(value), Some(class), "value: {value}");
    }
}

#[test]
fn does_not_flag_ordinary_content() {
    for value in [
        "application/json",
        "image/png",
        "payments",
        "v1/records",
        "hello world",
        "2026-12-29T00:00:00Z",
        "true",
        "Content-Type: application/json",
    ] {
        assert_eq!(scan_value(value), None, "value: {value}");
    }
}

#[test]
fn header_scan_finds_first_hit() {
    let headers = vec![
        ("accept".to_owned(), "application/json".to_owned()),
        ("content-type".to_owned(), "text/plain".to_owned()),
    ];
    assert_eq!(scan_headers(&headers), None);
    let headers = vec![
        ("accept".to_owned(), "application/json".to_owned()),
        ("x-token".to_owned(), "Bearer abcdefghijklmnop".to_owned()),
    ];
    assert_eq!(scan_headers(&headers), Some(SecretClass::Bearer));
}

#[test]
fn body_scan_finds_token_inside_jsonish_text() {
    let body = b"{\"key\":\"sk-abcdefghijklmnop\",\"value\":\"plain\"}";
    assert_eq!(scan_body(body), Some(SecretClass::ApiKey));
    let body = b"{\"key\":\"sk-abcdefghijklmnop\",\"plain\":\"hello world\"}";
    assert_eq!(scan_body(body), Some(SecretClass::ApiKey));
}

// ── Connector admission wiring ──────────────────────────────────

#[test]
fn attempt_with_jwt_shaped_accept_header_refuses_with_named_class() {
    // Space-free values pass header validation; a JWT-shaped value must
    // still refuse with the named class (the wire-reachable case).
    let headers = vec![(
        "accept".to_owned(),
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJwd3JpdHJhaW4ifQ.signature_part-0123456789".to_owned(),
    )];
    let attempt = attempt_with_headers(headers);
    let mut connector = RestrictedConnector::new(spec());
    match connector.admit(&attempt) {
        sovereign::connector::AdmitOutcome::Admitted { .. } => {
            panic!("expected CredentialPattern refusal, got admission")
        }
        sovereign::connector::AdmitOutcome::Denied { audit, error } => {
            assert_eq!(error.denial_class(), DenyClass::CredentialPattern);
            assert_eq!(audit.reason(), DenyClass::CredentialPattern);
            assert_eq!(audit.outcome(), ConnectorOutcome::NoSideEffect);
        }
    }
}

#[test]
fn spaced_bearer_value_is_refused_before_scan_by_header_validation() {
    // Documents the layering: a value whose class cannot be a valid header
    // is refused by the connector's own header validation (fail closed,
    // before the scan is consulted).
    let headers = vec![("accept".to_owned(), "Bearer abcdefghijklmnop".to_owned())];
    let attempt = attempt_with_headers(headers);
    let mut connector = RestrictedConnector::new(spec());
    match connector.admit(&attempt) {
        sovereign::connector::AdmitOutcome::Admitted { .. } => {
            panic!("expected refusal, got admission")
        }
        sovereign::connector::AdmitOutcome::Denied { audit, error } => {
            assert_eq!(error.denial_class(), DenyClass::InvalidHeaderValue);
            assert_eq!(audit.outcome(), ConnectorOutcome::NoSideEffect);
        }
    }
}

#[test]
fn attempt_with_jwt_shaped_content_type_refuses_with_named_class() {
    let headers = vec![(
        "content-type".to_owned(),
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJwd3JpdHJhaW4ifQ.signature_part-0123456789".to_owned(),
    )];
    let attempt = attempt_with_headers(headers);
    let mut connector = RestrictedConnector::new(spec());
    match connector.admit(&attempt) {
        sovereign::connector::AdmitOutcome::Admitted { .. } => {
            panic!("expected CredentialPattern refusal, got admission")
        }
        sovereign::connector::AdmitOutcome::Denied { audit, error } => {
            assert_eq!(error.denial_class(), DenyClass::CredentialPattern);
            assert_eq!(audit.outcome(), ConnectorOutcome::NoSideEffect);
        }
    }
}

#[test]
fn admissible_attempt_with_clean_headers_admits() {
    let attempt = attempt_with_headers(vec![("accept".to_owned(), "application/json".to_owned())]);
    let mut connector = RestrictedConnector::new(spec());
    match connector.admit(&attempt) {
        sovereign::connector::AdmitOutcome::Admitted { audit, .. } => {
            assert_eq!(audit.reason(), DenyClass::Permitted);
        }
        sovereign::connector::AdmitOutcome::Denied { error, .. } => {
            panic!("expected admission, got {error:?}")
        }
    }
}

#[test]
fn clean_attempt_is_never_denied_by_credential_scan() {
    // A valid attempt with no credentials must admit; the scan never fires.
    let attempt = attempt_with_headers(vec![
        ("accept".to_owned(), "application/json".to_owned()),
        ("content-type".to_owned(), "application/json".to_owned()),
    ]);
    let mut connector = RestrictedConnector::new(spec());
    match connector.admit(&attempt) {
        sovereign::connector::AdmitOutcome::Admitted { .. } => {}
        sovereign::connector::AdmitOutcome::Denied { error, .. } => {
            panic!("expected admission, got {error:?}")
        }
    }
}
