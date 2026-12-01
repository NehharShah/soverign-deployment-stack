#![forbid(unsafe_code)]
//! Acceptance tests for issue #28: a host-side secret-provider boundary —
//! purpose/destination authorization before any credential call, guest cannot
//! select the reference/provider/account, no credential in error/log/audit.

use sovereign::connector::{CredentialRef, Endpoint};
use sovereign::secrets::{
    AdmitOutcome, Decision, DenyClass, FinalizeOutcome, SecretAllocation, SecretError,
    SecretProvider, SecretRequest,
};
use std::time::{Duration, Instant};

const CANARY_BYTES: &[u8] = b"canary-credential-7f3a1b0c9d842e55aa0ff9e9a2b3c4d";

fn allocation() -> SecretAllocation {
    SecretAllocation::new(
        "payments-api",
        CredentialRef::new("cred:payments:read:token").expect("reference"),
        "secretless-v1",
        "account-a",
        Endpoint::new("api.example.com", 443).expect("endpoint"),
        Duration::from_secs(60),
    )
    .expect("allocation")
}

fn request() -> SecretRequest {
    SecretRequest::new(
        "payments-api",
        "cred:payments:read:token",
        "secretless-v1",
        "account-a",
        "api.example.com",
        443,
    )
    .expect("request")
}

fn response_frame(expiry_ms: u64) -> Vec<u8> {
    let hex = hex_encode(CANARY_BYTES);
    format!(
        r#"{{"kind":"secret_response","v":1,"reference":"cred:payments:read:token","provider":"secretless-v1","account":"account-a","purpose":"payments-api","dest_host":"api.example.com","dest_port":443,"expiry_ms":{expiry_ms},"bytes_hex":"{hex}"}}"#
    )
    .into_bytes()
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn admit(
    connector: &mut SecretProvider,
    request: &SecretRequest,
) -> sovereign::secrets::SecretLease {
    match connector.request_credential(request) {
        AdmitOutcome::Admitted { lease, .. } => lease,
        AdmitOutcome::Denied { audit, error } => {
            panic!("expected admission, got {error:?} audit={audit:?}")
        }
    }
}

fn deny(outcome: AdmitOutcome) -> (sovereign::secrets::SecretAudit, SecretError) {
    match outcome {
        AdmitOutcome::Denied { audit, error } => (audit, error),
        AdmitOutcome::Admitted { .. } => panic!("expected denial"),
    }
}

fn grant(
    outcome: FinalizeOutcome,
) -> (
    sovereign::secrets::HostCredential,
    sovereign::secrets::SecretAudit,
) {
    match outcome {
        FinalizeOutcome::Granted { credential, audit } => (credential, audit),
        FinalizeOutcome::Denied { audit, error } => {
            panic!("expected grant, got {error:?} audit={audit:?}")
        }
    }
}

fn deny_finalize(outcome: FinalizeOutcome) -> (sovereign::secrets::SecretAudit, SecretError) {
    match outcome {
        FinalizeOutcome::Denied { audit, error } => (audit, error),
        FinalizeOutcome::Granted { .. } => panic!("expected finalize denial"),
    }
}

// ---------------------------------------------------------------------------
// Allocation construction — fail closed on unapproved shape.
// ---------------------------------------------------------------------------

#[test]
fn allocation_construction_rejects_invalid_values() {
    let endpoint = Endpoint::new("api.example.com", 443).unwrap();
    let reference = CredentialRef::new("cred:payments:read:token").unwrap();

    // Purpose / provider / account are scope tokens — invalid shapes refused.
    for (purpose, provider, account) in [
        ("", "secretless-v1", "account-a"),
        ("bad purpose!", "secretless-v1", "account-a"),
        ("payments-api", "", "account-a"),
        ("payments-api", "secretless-v1", ""),
        ("payments-api", "bad provider!", "account-a"),
        ("payments-api", "secretless-v1", "bad-account-@"),
    ] {
        assert!(
            SecretAllocation::new(
                purpose,
                reference.clone(),
                provider,
                account,
                endpoint.clone(),
                Duration::from_secs(60),
            )
            .is_err(),
            "({purpose}, {provider}, {account}) must not construct an allocation"
        );
    }

    // Lifetime must be positive and short-lived (<= 24h).
    for lifetime in [Duration::from_millis(0), Duration::from_secs(86_401)] {
        assert!(
            SecretAllocation::new(
                "payments-api",
                reference.clone(),
                "secretless-v1",
                "account-a",
                endpoint.clone(),
                lifetime,
            )
            .is_err(),
            "lifetime {lifetime:?} must not construct an allocation"
        );
    }

    // Boundary lifetimes accepted exactly at the bounds.
    for lifetime_ms in [1u64, 86_400_000u64] {
        assert!(
            SecretAllocation::new(
                "payments-api",
                reference.clone(),
                "secretless-v1",
                "account-a",
                endpoint.clone(),
                Duration::from_millis(lifetime_ms),
            )
            .is_ok(),
            "lifetime {lifetime_ms}ms must construct"
        );
    }

    // A bad destination reference.
    assert!(Endpoint::new("127.0.0.1", 443).is_err());
    assert!(Endpoint::new("api.example.com.", 443).is_err());
}

// ---------------------------------------------------------------------------
// Happy path — the granted credential is host-side.
// ---------------------------------------------------------------------------

#[test]
fn happy_path_grant_returns_host_credential() {
    let mut connector = SecretProvider::new(allocation());
    let lease = admit(&mut connector, &request());

    // The request frame carries exactly the allocation's values — nothing else,
    // no guest-declared reference/provider/account beyond the approved ones.
    let parsed: serde_json::Value = serde_json::from_slice(lease.frame()).expect("frame parses");
    assert_eq!(parsed["kind"], "secret_request");
    assert_eq!(parsed["v"], 1);
    assert_eq!(parsed["reference"], "cred:payments:read:token");
    assert_eq!(parsed["provider"], "secretless-v1");
    assert_eq!(parsed["account"], "account-a");
    assert_eq!(parsed["purpose"], "payments-api");
    assert_eq!(parsed["dest_host"], "api.example.com");
    assert_eq!(parsed["dest_port"], 443);
    assert_eq!(parsed["max_expiry_ms"], 60_000);

    let (credential, audit) = grant(connector.finalize_credential(lease, &response_frame(30_000)));

    assert_eq!(credential.purpose(), "payments-api");
    assert_eq!(credential.destination().host(), "api.example.com");
    assert_eq!(credential.destination().port(), 443);
    assert_eq!(credential.provider(), "secretless-v1");
    assert_eq!(credential.account(), "account-a");
    assert_eq!(credential.bytes(), CANARY_BYTES);
    assert!(!credential.expired());
    let remaining = credential
        .expires_at()
        .saturating_duration_since(Instant::now());
    assert!(remaining <= Duration::from_millis(30_000));

    assert_eq!(audit.decision(), Decision::Allow);
    assert_eq!(audit.reason(), DenyClass::Permitted);
    assert_eq!(audit.outcome(), sovereign::secrets::Outcome::Granted);
    assert_eq!(connector.effects(), 1);

    let summary = audit.redacted_summary();
    assert!(summary.contains("purpose=payments-api"));
    assert!(summary.contains("destination=api.example.com:443"));
    assert!(summary.contains("provider=secretless-v1"));
    assert!(summary.contains("account=account-a"));
    assert!(summary.contains("outcome=Granted"));
    // Redacted: the credential bytes and the reference are never printed.
    assert!(!summary.contains("cred:payments:read:token"));
    assert!(!summary.contains("canary"));
    assert!(!summary.contains("canary-credential"));
}

#[test]
fn debug_output_never_prints_credential_bytes() {
    let mut connector = SecretProvider::new(allocation());
    let lease = admit(&mut connector, &request());
    let (credential, _audit) = grant(connector.finalize_credential(lease, &response_frame(30_000)));
    let debug = format!("{credential:?}");
    assert!(debug.contains("<49 bytes>"));
    assert!(!debug.contains("CANARY"));
    assert!(!debug.contains("canary-credential-7f3a1b0c"));
}

// ---------------------------------------------------------------------------
// Admission refusals — before any provider contact.
// ---------------------------------------------------------------------------

#[test]
fn purpose_mismatch_denies_before_provider() {
    let wrong = SecretRequest::new(
        "other-purpose",
        "cred:payments:read:token",
        "secretless-v1",
        "account-a",
        "api.example.com",
        443,
    )
    .expect("request");
    let mut connector = SecretProvider::new(allocation());
    let (audit, error) = deny(connector.request_credential(&wrong));
    assert_eq!(error, SecretError::PurposeMismatch);
    assert_eq!(audit.reason(), DenyClass::PurposeMismatch);
    assert_eq!(audit.outcome(), sovereign::secrets::Outcome::NoSideEffect);
    assert_eq!(connector.effects(), 0);
}

#[test]
fn reference_provider_account_mismatch_denies() {
    for (label, reference, provider, account) in [
        (
            "reference",
            "cred:other:read:token",
            "secretless-v1",
            "account-a",
        ),
        (
            "provider",
            "cred:payments:read:token",
            "other-provider-v1",
            "account-a",
        ),
        (
            "account",
            "cred:payments:read:token",
            "secretless-v1",
            "account-b",
        ),
    ] {
        let mut connector = SecretProvider::new(allocation());
        let request = SecretRequest::new(
            "payments-api",
            reference,
            provider,
            account,
            "api.example.com",
            443,
        )
        .expect("request");
        let (audit, error) = deny(connector.request_credential(&request));
        assert_eq!(connector.effects(), 0);
        match label {
            "reference" => {
                assert_eq!(error, SecretError::ReferenceMismatch);
                assert_eq!(audit.reason(), DenyClass::ReferenceMismatch);
            }
            "provider" => {
                assert_eq!(error, SecretError::ProviderMismatch);
                assert_eq!(audit.reason(), DenyClass::ProviderMismatch);
            }
            "account" => {
                assert_eq!(error, SecretError::AccountMismatch);
                assert_eq!(audit.reason(), DenyClass::AccountMismatch);
            }
            _ => unreachable!(),
        }
    }
}

#[test]
fn destination_mismatch_denies() {
    let wrong_host = SecretRequest::new(
        "payments-api",
        "cred:payments:read:token",
        "secretless-v1",
        "account-a",
        "other.example.com",
        443,
    )
    .expect("request");
    let mut connector = SecretProvider::new(allocation());
    let (audit, error) = deny(connector.request_credential(&wrong_host));
    assert_eq!(error, SecretError::DestinationMismatch);
    assert_eq!(audit.reason(), DenyClass::DestinationMismatch);
    assert_eq!(connector.effects(), 0);

    let wrong_port = SecretRequest::new(
        "payments-api",
        "cred:payments:read:token",
        "secretless-v1",
        "account-a",
        "api.example.com",
        8443,
    )
    .expect("request");
    let mut connector = SecretProvider::new(allocation());
    let (_, error) = deny(connector.request_credential(&wrong_port));
    assert_eq!(error, SecretError::DestinationMismatch);
}

#[test]
fn empty_fields_are_refused() {
    assert!(
        SecretRequest::new(
            "",
            "cred:payments:read:token",
            "secretless-v1",
            "account-a",
            "api.example.com",
            443,
        )
        .is_err()
    );
    assert!(
        SecretRequest::new(
            "payments-api",
            "",
            "secretless-v1",
            "account-a",
            "api.example.com",
            443,
        )
        .is_err()
    );
    assert!(
        SecretRequest::new(
            "payments-api",
            "cred:payments:read:token",
            "secretless-v1",
            "account-a",
            "",
            443,
        )
        .is_err()
    );
}

// ---------------------------------------------------------------------------
// Response refusals — the provider must not be trusted.
// ---------------------------------------------------------------------------

#[test]
fn response_garbage_and_unknown_fields_are_refused() {
    let mut connector = SecretProvider::new(allocation());
    let lease = admit(&mut connector, &request());
    let (_, error) = deny_finalize(connector.finalize_credential(lease, b"not json"));
    assert_eq!(error, SecretError::MalformedFrame);

    let mut connector = SecretProvider::new(allocation());
    let lease = admit(&mut connector, &request());
    let (_, error) = deny_finalize(connector.finalize_credential(
        lease,
        br#"{"kind":"secret_response","v":1,"reference":"cred:payments:read:token","provider":"secretless-v1","account":"account-a","purpose":"payments-api","dest_host":"api.example.com","dest_port":443,"expiry_ms":1000,"bytes_hex":"ab","secret":"value"}"#,
    ));
    assert_eq!(error, SecretError::MalformedFrame);

    let mut connector = SecretProvider::new(allocation());
    let lease = admit(&mut connector, &request());
    let (_, error) = deny_finalize(connector.finalize_credential(
        lease,
        br#"{"kind":"secret_request","v":1,"reference":"cred:payments:read:token","provider":"secretless-v1","account":"account-a","purpose":"payments-api","dest_host":"api.example.com","dest_port":443,"max_expiry_ms":60000}"#,
    ));
    assert_eq!(error, SecretError::MalformedFrame);
}

#[test]
fn response_wrong_version_is_refused() {
    let mut connector = SecretProvider::new(allocation());
    let lease = admit(&mut connector, &request());
    let frame = response_frame(30_000);
    let frame = {
        let text = String::from_utf8(frame).unwrap();
        text.replace(r#""v":1"#, r#""v":2"#).into_bytes()
    };
    let (_, error) = deny_finalize(connector.finalize_credential(lease, &frame));
    assert_eq!(error, SecretError::UnsupportedVersion);
    assert_eq!(connector.effects(), 0);
}

#[test]
fn response_mismatch_is_refused() {
    // Wrong reference.
    let mut connector = SecretProvider::new(allocation());
    let lease = admit(&mut connector, &request());
    let frame = response_frame(30_000);
    let frame = String::from_utf8(frame)
        .unwrap()
        .replace("cred:payments:read:token", "cred:evil:read:token")
        .into_bytes();
    let (_, error) = deny_finalize(connector.finalize_credential(lease, &frame));
    assert_eq!(error, SecretError::ReferenceMismatch);

    // Wrong provider.
    let mut connector = SecretProvider::new(allocation());
    let lease = admit(&mut connector, &request());
    let frame = response_frame(30_000);
    let frame = String::from_utf8(frame)
        .unwrap()
        .replace("secretless-v1", "other-provider-v1")
        .into_bytes();
    let (_, error) = deny_finalize(connector.finalize_credential(lease, &frame));
    assert_eq!(error, SecretError::ProviderMismatch);

    // Wrong account.
    let mut connector = SecretProvider::new(allocation());
    let lease = admit(&mut connector, &request());
    let frame = response_frame(30_000);
    let frame = String::from_utf8(frame)
        .unwrap()
        .replace("account-a", "account-b")
        .into_bytes();
    let (_, error) = deny_finalize(connector.finalize_credential(lease, &frame));
    assert_eq!(error, SecretError::AccountMismatch);

    // Wrong purpose.
    let mut connector = SecretProvider::new(allocation());
    let lease = admit(&mut connector, &request());
    let frame = response_frame(30_000);
    let frame = String::from_utf8(frame)
        .unwrap()
        .replace("payments-api", "other-purpose")
        .into_bytes();
    let (_, error) = deny_finalize(connector.finalize_credential(lease, &frame));
    assert_eq!(error, SecretError::PurposeMismatch);

    // Wrong destination host.
    let mut connector = SecretProvider::new(allocation());
    let lease = admit(&mut connector, &request());
    let frame = response_frame(30_000);
    let frame = String::from_utf8(frame)
        .unwrap()
        .replace("api.example.com", "evil.example.com")
        .into_bytes();
    let (_, error) = deny_finalize(connector.finalize_credential(lease, &frame));
    assert_eq!(error, SecretError::DestinationMismatch);

    // Wrong destination port.
    let mut connector = SecretProvider::new(allocation());
    let lease = admit(&mut connector, &request());
    let frame = response_frame(30_000);
    let frame = String::from_utf8(frame)
        .unwrap()
        .replace("\"dest_port\":443", "\"dest_port\":8443")
        .into_bytes();
    let (_, error) = deny_finalize(connector.finalize_credential(lease, &frame));
    assert_eq!(error, SecretError::DestinationMismatch);

    assert_eq!(connector.effects(), 0);
}

#[test]
fn response_expiry_bounds_are_enforced() {
    // Expiry exactly at the lifetime bound is allowed.
    let mut connector = SecretProvider::new(allocation());
    let lease = admit(&mut connector, &request());
    let (_credential, audit) = grant(connector.finalize_credential(lease, &response_frame(60_000)));
    assert_eq!(audit.outcome(), sovereign::secrets::Outcome::Granted);

    // Zero expiry — dead on arrival.
    let mut connector = SecretProvider::new(allocation());
    let lease = admit(&mut connector, &request());
    let (_, error) = deny_finalize(connector.finalize_credential(lease, &response_frame(0)));
    assert_eq!(error, SecretError::ExpiredCredential);

    // Over the lifetime bound.
    let mut connector = SecretProvider::new(allocation());
    let lease = admit(&mut connector, &request());
    let (_, error) = deny_finalize(connector.finalize_credential(lease, &response_frame(60_001)));
    assert_eq!(error, SecretError::UnboundedExpiry);
    assert_eq!(connector.effects(), 0);
}

#[test]
fn response_hex_and_size_bounds_are_enforced() {
    // Odd-length hex.
    let mut connector = SecretProvider::new(allocation());
    let lease = admit(&mut connector, &request());
    let frame = r#"{"kind":"secret_response","v":1,"reference":"cred:payments:read:token","provider":"secretless-v1","account":"account-a","purpose":"payments-api","dest_host":"api.example.com","dest_port":443,"expiry_ms":1000,"bytes_hex":"abc"}"#.to_string();
    let (_, error) = deny_finalize(connector.finalize_credential(lease, frame.as_bytes()));
    assert_eq!(error, SecretError::MalformedHex);

    // Non-hex characters.
    let mut connector = SecretProvider::new(allocation());
    let lease = admit(&mut connector, &request());
    let frame = r#"{"kind":"secret_response","v":1,"reference":"cred:payments:read:token","provider":"secretless-v1","account":"account-a","purpose":"payments-api","dest_host":"api.example.com","dest_port":443,"expiry_ms":1000,"bytes_hex":"zzzz"}"#.to_string();
    let (_, error) = deny_finalize(connector.finalize_credential(lease, frame.as_bytes()));
    assert_eq!(error, SecretError::MalformedHex);

    // Hex decoding to more bytes than the approved bound.
    let mut connector = SecretProvider::new(allocation());
    let lease = admit(&mut connector, &request());
    let big_bytes = vec![b'x'; 4097];
    let frame = format!(
        r#"{{"kind":"secret_response","v":1,"reference":"cred:payments:read:token","provider":"secretless-v1","account":"account-a","purpose":"payments-api","dest_host":"api.example.com","dest_port":443,"expiry_ms":1000,"bytes_hex":"{}"}}"#,
        hex_encode(&big_bytes)
    );
    let (_, error) = deny_finalize(connector.finalize_credential(lease, frame.as_bytes()));
    assert_eq!(error, SecretError::OversizedBytes);
    assert_eq!(connector.effects(), 0);
}

#[test]
fn grant_is_unique_per_lease() {
    let mut connector = SecretProvider::new(allocation());
    let lease = admit(&mut connector, &request());
    let outcome = connector.finalize_credential(lease, &response_frame(30_000));
    assert!(matches!(outcome, FinalizeOutcome::Granted { .. }));
    assert_eq!(connector.effects(), 1);
}
