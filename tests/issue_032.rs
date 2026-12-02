#![forbid(unsafe_code)]
//! Acceptance tests for issue #32: host-side authorized AWS signing —
//! SigV4 over vetted RustCrypto hmac/sha2, pinned against the OFFICIAL AWS
//! SigV4 test suite vectors, with capability-bound authorization, explicit
//! refusals for streaming/presigned/SigV4a/query/custom-header variants and
//! no secret in any output surface.
//!
//! Vector provenance (INV-014): the suite's official credentials are
//! AKIDEXAMPLE / "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", region
//! us-east-1, service "service", timestamp 20150830T123600Z. Byte-for-byte
//! official pins (expected signatures retrieved verbatim from
//! upstream-published copies of the suite): `get-vanilla` and
//! `post-vanilla`. The `post-x-www-form-urlencoded`-shaped value below is
//! NOT an official pin: the adapter always signs `content-length` for
//! non-empty bodies, so its header set is a superset of that vector's — the
//! embedded signature is a locally-derived consistency value covering the
//! full header set (its canonicalization math is corroborated by the two
//! official pins).

use sovereign::authority::Resource;
use sovereign::aws::{
    AwsCredential, AwsSigningError, AwsSigningPlan, Decision, DenyClass as AwsDenyClass,
    HeaderProfile, Outcome, SignOutcome, SigningTimestamp,
};
use sovereign::connector::{
    AdmitOutcome, ConnectorSpec, CredentialRef, Endpoint, HttpAttempt, HttpMethod,
    RestrictedConnector, Scheme,
};
use std::time::Duration;

const VECTOR_SECRET: &[u8] = b"wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
const VECTOR_AKID: &str = "AKIDEXAMPLE";
/// 20150830T123600Z, the official suite timestamp.
const VECTOR_EPOCH_SECS: u64 = 1_440_938_160;
/// Official `get-vanilla` signature (upstream-published).
const VANILLA_SIGNATURE: &str = "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31";
/// Official `post-vanilla` signature (upstream-published).
const POST_VANILLA_SIGNATURE: &str =
    "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b";
/// Locally-derived consistency value for the adapter's expanded header set
/// on the `post-x-www-form-urlencoded` shape (NOT an official pin).
const DERIVED_POST_FORM_SIGNATURE: &str =
    "d3875051da38690788ef43de4db0d8f280229d82040bfac253562e56c3f20e0b";
const POST_FORM_BODY: &[u8] = b"Param1=value1";
/// The official vector's signed payload hash for the body above.
const POST_FORM_PAYLOAD_HASH: &str =
    "9095672bbd1f56dfc5b65f3e153adc8731a4a654192329106275f4c7b24d0b6e";

fn vector_credential() -> AwsCredential {
    AwsCredential::new(
        VECTOR_AKID,
        VECTOR_SECRET.to_vec(),
        None::<&[u8]>,
        "account-a",
    )
    .expect("credential")
}

fn vector_timestamp() -> SigningTimestamp {
    SigningTimestamp {
        epoch_secs: VECTOR_EPOCH_SECS,
    }
}

fn resource() -> Resource {
    Resource::new("payments", "account-a", "intents").expect("resource")
}

fn spec_get_root() -> ConnectorSpec {
    let credential = CredentialRef::new("cred:aws:read:token").expect("credential");
    ConnectorSpec::new(
        "payments",
        Endpoint::new("example.amazonaws.com", 443).expect("endpoint"),
        HttpMethod::Get,
        "/",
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

fn spec_post_form() -> ConnectorSpec {
    let credential = CredentialRef::new("cred:aws:form:token").expect("credential");
    ConnectorSpec::new(
        "payments",
        Endpoint::new("example.amazonaws.com", 443).expect("endpoint"),
        HttpMethod::Post,
        "/",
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

fn attempt_get(spec: &ConnectorSpec) -> HttpAttempt {
    HttpAttempt::new(
        "GET",
        spec.path(),
        Scheme::Tls,
        spec.endpoint().host(),
        spec.endpoint().host(),
        spec.resource().clone(),
        None,
        vec![],
    )
    .expect("attempt")
}

fn attempt_post(spec: &ConnectorSpec) -> HttpAttempt {
    HttpAttempt::new(
        "POST",
        spec.path(),
        Scheme::Tls,
        spec.endpoint().host(),
        spec.endpoint().host(),
        spec.resource().clone(),
        Some(u64::try_from(POST_FORM_BODY.len()).expect("u64")),
        vec![],
    )
    .expect("attempt")
}

fn admit(spec: &ConnectorSpec, attempt: &HttpAttempt) -> sovereign::connector::Lease {
    let mut connector = RestrictedConnector::new(spec.clone());
    match connector.admit(attempt) {
        AdmitOutcome::Admitted { lease, .. } => lease,
        AdmitOutcome::Denied { error, .. } => panic!("expected admission, got {error:?}"),
    }
}

fn expect_signed(outcome: SignOutcome) -> sovereign::aws::SignedAwsRequest {
    match outcome {
        SignOutcome::Signed { request, audit } => {
            assert_eq!(audit.decision(), Decision::Allow);
            assert_eq!(audit.outcome(), Outcome::Signed);
            request
        }
        SignOutcome::Denied { error, .. } => panic!("expected signature, got {error:?}"),
    }
}

fn expect_denied(outcome: SignOutcome) -> sovereign::aws::SigningAudit {
    match outcome {
        SignOutcome::Denied { audit, error } => {
            assert_eq!(audit.decision(), Decision::Deny);
            assert_eq!(audit.outcome(), Outcome::NoSideEffect);
            let _ = error;
            audit
        }
        SignOutcome::Signed { .. } => panic!("expected refusal"),
    }
}

// ---------------------------------------------------------------------------
// Official AWS SigV4 test suite vectors — the signing procedure is verified
// byte-for-byte against the upstream-published expected signatures.
// ---------------------------------------------------------------------------

#[test]
fn official_vector_get_vanilla_matches() {
    let spec = spec_get_root();
    let attempt = attempt_get(&spec);
    let lease = admit(&spec, &attempt);
    let plan = AwsSigningPlan::new(
        &spec,
        "service",
        "us-east-1",
        "account-a",
        HeaderProfile::Standard,
        None,
    )
    .expect("plan");
    let request = expect_signed(plan.sign(
        &lease,
        &attempt,
        &vector_credential(),
        vector_timestamp(),
        b"",
    ));
    let expected = format!(
        "AWS4-HMAC-SHA256 Credential={}/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature={VANILLA_SIGNATURE}",
        VECTOR_AKID
    );
    assert_eq!(request.authorization_header(), Some(&expected as &str));
    assert_eq!(request.host(), "example.amazonaws.com");
    // Empty body: the full-payload hash of "" is the AES-GCM empty hash of
    // the algorithm (e3b0...), which the signature covers via the canonical
    // request; the header set is exactly the vector's two signed headers.
    let names: Vec<&str> = request.headers().iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, vec!["authorization", "x-amz-date"]);
}

#[test]
fn official_vector_post_vanilla_matches() {
    // Official `post-vanilla`: POST /, empty body, SignedHeaders
    // host;x-amz-date. The adapter reproduces it exactly (Standard profile,
    // no content type, empty body signs no content-length).
    let spec = spec_post_form();
    let attempt = HttpAttempt::new(
        "POST",
        spec.path(),
        Scheme::Tls,
        spec.endpoint().host(),
        spec.endpoint().host(),
        spec.resource().clone(),
        None,
        vec![],
    )
    .expect("attempt");
    let lease = admit(&spec, &attempt);
    let plan = AwsSigningPlan::new(
        &spec,
        "service",
        "us-east-1",
        "account-a",
        HeaderProfile::Standard,
        None,
    )
    .expect("plan");
    let request = expect_signed(plan.sign(
        &lease,
        &attempt,
        &vector_credential(),
        vector_timestamp(),
        b"",
    ));
    let expected = format!(
        "AWS4-HMAC-SHA256 Credential={}/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature={POST_VANILLA_SIGNATURE}",
        VECTOR_AKID
    );
    assert_eq!(request.authorization_header(), Some(&expected as &str));
}

#[test]
fn derived_post_form_shape_is_self_consistent() {
    let spec = spec_post_form();
    let attempt = attempt_post(&spec);
    let lease = admit(&spec, &attempt);
    let plan = AwsSigningPlan::new(
        &spec,
        "service",
        "us-east-1",
        "account-a",
        HeaderProfile::PayloadBound,
        Some("application/x-www-form-urlencoded"),
    )
    .expect("plan");
    let request = expect_signed(plan.sign(
        &lease,
        &attempt,
        &vector_credential(),
        vector_timestamp(),
        POST_FORM_BODY,
    ));
    // The signed payload hash equals the vector's official value.
    assert_eq!(request.payload_hash(), POST_FORM_PAYLOAD_HASH);
    let expected = format!(
        "AWS4-HMAC-SHA256 Credential={}/20150830/us-east-1/service/aws4_request, SignedHeaders=content-length;content-type;host;x-amz-content-sha256;x-amz-date, Signature={DERIVED_POST_FORM_SIGNATURE}",
        VECTOR_AKID
    );
    assert_eq!(request.authorization_header(), Some(&expected as &str));
    // The signed headers appear in canonical (sorted) order alongside the
    // authorization header.
    let jsonned = format!("{request:?}");
    assert!(jsonned.contains("content-length"), "{jsonned}");
    assert!(
        !jsonned.contains(VECTOR_AKID),
        "debug never prints credential ids"
    );
}

// ---------------------------------------------------------------------------
// Scope binding: service/region/account and host bind the signature; drift
// or plan retargeting changes the output or refuses.
// ---------------------------------------------------------------------------

#[test]
fn scope_binding_changes_the_signature() {
    let spec = spec_post_form();
    let attempt = attempt_post(&spec);
    let lease = admit(&spec, &attempt);
    let sign_with = |service: &str, region: &str| {
        let plan = AwsSigningPlan::new(
            &spec,
            service,
            region,
            "account-a",
            HeaderProfile::Standard,
            None,
        )
        .expect("plan");
        match plan.sign(
            &lease,
            &attempt,
            &vector_credential(),
            vector_timestamp(),
            POST_FORM_BODY,
        ) {
            SignOutcome::Signed { request, .. } => request.authorization_header().map(String::from),
            SignOutcome::Denied { error, .. } => panic!("unexpected denial: {error:?}"),
        }
    };
    let base = sign_with("service", "us-east-1").unwrap();
    let other_region = sign_with("service", "eu-west-1").unwrap();
    let other_service = sign_with("other", "us-east-1").unwrap();
    assert_ne!(base, other_region);
    assert_ne!(base, other_service);
    // The scope string names the exact service/region binding.
    assert!(base.contains("/20150830/us-east-1/service/aws4_request,"));
    assert!(other_region.contains("/20150830/eu-west-1/service/aws4_request,"));
}

#[test]
fn body_determines_the_payload_hash_and_signature() {
    let spec = spec_post_form();
    let attempt = attempt_post(&spec);
    let lease = admit(&spec, &attempt);
    let plan = AwsSigningPlan::new(
        &spec,
        "service",
        "us-east-1",
        "account-a",
        HeaderProfile::PayloadBound,
        None,
    )
    .expect("plan");
    let signed_a = expect_signed(plan.sign(
        &lease,
        &attempt,
        &vector_credential(),
        vector_timestamp(),
        POST_FORM_BODY,
    ));
    let signed_b = expect_signed(plan.sign(
        &lease,
        &attempt,
        &vector_credential(),
        vector_timestamp(),
        b"Param1=value2",
    ));
    assert_ne!(signed_a.payload_hash(), signed_b.payload_hash());
    let sig_a = signed_a.authorization_header().unwrap();
    let sig_b = signed_b.authorization_header().unwrap();
    assert_ne!(sig_a, sig_b);
    // Deterministic for identical inputs.
    let signed_a2 = expect_signed(plan.sign(
        &lease,
        &attempt,
        &vector_credential(),
        vector_timestamp(),
        POST_FORM_BODY,
    ));
    assert_eq!(
        signed_a.authorization_header(),
        signed_a2.authorization_header()
    );
}

#[test]
fn timestamp_formats_match_the_official_representation() {
    let stamp = vector_timestamp();
    assert_eq!(stamp.amz_datetime(), "20150830T123600Z");
    assert_eq!(stamp.amz_date(), "20150830");
    // Now round-trips through the same civil decomposition (bounded sanity,
    // not a wall-clock claim).
    let later = SigningTimestamp {
        epoch_secs: VECTOR_EPOCH_SECS + 90,
    };
    assert_eq!(later.amz_datetime(), "20150830T123730Z");
}

// ---------------------------------------------------------------------------
// Session credentials: the token is signed (never embedded elsewhere), and
// the whole credential surface is redacted.
// ---------------------------------------------------------------------------

#[test]
fn session_token_is_signed_xor_denied_by_shape() {
    let spec = spec_post_form();
    let attempt = attempt_post(&spec);
    let lease = admit(&spec, &attempt);
    let token = b"sts-session-token-material";
    let token_str = String::from_utf8_lossy(token).to_string();
    let credential = AwsCredential::new(
        VECTOR_AKID,
        VECTOR_SECRET.to_vec(),
        Some(token.to_vec()),
        "account-a",
    )
    .expect("credential");
    let plan = AwsSigningPlan::new(
        &spec,
        "service",
        "us-east-1",
        "account-a",
        HeaderProfile::Standard,
        None,
    )
    .expect("plan");
    let signed = expect_signed(plan.sign(
        &lease,
        &attempt,
        &credential,
        vector_timestamp(),
        POST_FORM_BODY,
    ));
    // The token is part of the signed header set (public session semantics)
    // and its signature differs from the no-session signature.
    assert!(
        signed
            .headers()
            .iter()
            .any(|(n, v)| n == "x-amz-security-token" && *v == token_str)
    );
    let no_session = expect_signed(plan.sign(
        &lease,
        &attempt,
        &vector_credential(),
        vector_timestamp(),
        POST_FORM_BODY,
    ));
    assert_ne!(
        signed.authorization_header(),
        no_session.authorization_header()
    );

    // Empty/insane session tokens refuse.
    let bad = AwsCredential::new(VECTOR_AKID, VECTOR_SECRET.to_vec(), Some(""), "account-a");
    assert_eq!(bad.unwrap_err(), AwsSigningError::InvalidCredential);
    let bad_debug = format!(
        "{:?}",
        AwsCredential::new(
            VECTOR_AKID,
            VECTOR_SECRET.to_vec(),
            None::<&[u8]>,
            "account-a"
        )
        .unwrap()
    );
    assert!(!bad_debug.contains(VECTOR_AKID));
    assert!(!bad_debug.contains("wJalrXUtnFEMI"));
}

#[test]
fn credential_shape_failures_refuse() {
    for bad_result in [
        AwsCredential::new("", VECTOR_SECRET.to_vec(), None::<&[u8]>, "account-a"),
        AwsCredential::new(VECTOR_AKID, Vec::<u8>::new(), None::<&[u8]>, "account-a"),
        AwsCredential::new(VECTOR_AKID, vec![b'a'; 4097], None::<&[u8]>, "account-a"),
        AwsCredential::new(
            VECTOR_AKID,
            VECTOR_SECRET.to_vec(),
            None::<&[u8]>,
            "UPPER-CASE!",
        ),
        AwsCredential::new(VECTOR_AKID, VECTOR_SECRET.to_vec(), None::<&[u8]>, ""),
    ] {
        assert_eq!(bad_result.unwrap_err(), AwsSigningError::InvalidCredential);
    }
}

// ---------------------------------------------------------------------------
// Unauthorized signing: capability-bound lease + drift revalidation.
// ---------------------------------------------------------------------------

#[test]
fn cross_capability_lease_and_expired_lease_refuse() {
    let spec = spec_post_form();
    let plan = AwsSigningPlan::new(
        &spec,
        "service",
        "us-east-1",
        "account-a",
        HeaderProfile::Standard,
        None,
    )
    .expect("plan");
    let attempt = attempt_post(&spec);

    // A lease from another connector/capability is not an authorization.
    let other = ConnectorSpec::new(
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
    let lease_b = admit(
        &other,
        &HttpAttempt::new(
            "POST",
            other.path(),
            Scheme::Tls,
            other.endpoint().host(),
            other.endpoint().host(),
            other.resource().clone(),
            Some(16),
            vec![],
        )
        .expect("attempt b"),
    );
    let audit = expect_denied(plan.sign(
        &lease_b,
        &attempt,
        &vector_credential(),
        vector_timestamp(),
        POST_FORM_BODY,
    ));
    assert_eq!(audit.reason(), AwsDenyClass::CapabilityMismatch);
    assert!(audit.redacted_summary().contains("capability-mismatch"));

    // An expired lease refuses (short-deadline spec of the same shape).
    let short = ConnectorSpec::new(
        "payments",
        Endpoint::new("example.amazonaws.com", 443).expect("endpoint"),
        HttpMethod::Post,
        "/",
        resource(),
        200,
        1024,
        4096,
        Duration::from_millis(2),
        2,
        CredentialRef::new("cred:aws:form:token").expect("credential"),
    )
    .expect("short spec");
    let short_plan = AwsSigningPlan::new(
        &short,
        "service",
        "us-east-1",
        "account-a",
        HeaderProfile::Standard,
        None,
    )
    .expect("plan");
    let short_lease = admit(&short, &attempt_post(&short));
    std::thread::sleep(Duration::from_millis(15));
    let audit = expect_denied(short_plan.sign(
        &short_lease,
        &attempt_post(&short),
        &vector_credential(),
        vector_timestamp(),
        POST_FORM_BODY,
    ));
    assert_eq!(audit.reason(), AwsDenyClass::LeaseExpired);
}

#[test]
fn signed_body_must_match_the_admitted_declared_length() {
    let spec = spec_post_form();
    let plan = AwsSigningPlan::new(
        &spec,
        "service",
        "us-east-1",
        "account-a",
        HeaderProfile::Standard,
        None,
    )
    .expect("plan");
    let declared_attempt = attempt_post(&spec); // declares Some(13)
    let lease = admit(&spec, &declared_attempt);
    // Mis-sliced body: signer is asked to sign 12 bytes for a 13-byte
    // declared attempt — refused, never silently signed.
    let audit = expect_denied(plan.sign(
        &lease,
        &declared_attempt,
        &vector_credential(),
        vector_timestamp(),
        b"Param1=value",
    ));
    assert_eq!(audit.reason(), AwsDenyClass::AttemptDrift);
    // A body for an attempt that declared none — likewise refused.
    let undeclared = HttpAttempt::new(
        "POST",
        spec.path(),
        Scheme::Tls,
        spec.endpoint().host(),
        spec.endpoint().host(),
        spec.resource().clone(),
        None,
        vec![],
    )
    .expect("attempt");
    let lease_n = admit(&spec, &undeclared);
    let audit = expect_denied(plan.sign(
        &lease_n,
        &undeclared,
        &vector_credential(),
        vector_timestamp(),
        POST_FORM_BODY,
    ));
    assert_eq!(audit.reason(), AwsDenyClass::AttemptDrift);
    // The exact declared body signs.
    expect_signed(plan.sign(
        &lease,
        &declared_attempt,
        &vector_credential(),
        vector_timestamp(),
        POST_FORM_BODY,
    ));
}

#[test]
fn credential_account_mismatch_refuses() {
    let spec = spec_post_form();
    let plan = AwsSigningPlan::new(
        &spec,
        "service",
        "us-east-1",
        "account-a",
        HeaderProfile::Standard,
        None,
    )
    .expect("plan");
    let attempt = attempt_post(&spec);
    let lease = admit(&spec, &attempt);
    let other_account = AwsCredential::new(
        VECTOR_AKID,
        VECTOR_SECRET.to_vec(),
        None::<&[u8]>,
        "account-b",
    )
    .expect("credential b");
    let audit = expect_denied(plan.sign(
        &lease,
        &attempt,
        &other_account,
        vector_timestamp(),
        POST_FORM_BODY,
    ));
    assert_eq!(audit.reason(), AwsDenyClass::AccountMismatch);
    // The matching account signs.
    expect_signed(plan.sign(
        &lease,
        &attempt,
        &vector_credential(),
        vector_timestamp(),
        POST_FORM_BODY,
    ));
}

#[test]
fn non_utf8_secret_refuses_at_signing() {
    let spec = spec_post_form();
    let plan = AwsSigningPlan::new(
        &spec,
        "service",
        "us-east-1",
        "account-a",
        HeaderProfile::Standard,
        None,
    )
    .expect("plan");
    let attempt = attempt_post(&spec);
    let lease = admit(&spec, &attempt);
    let mut not_utf8 = VECTOR_SECRET.to_vec();
    not_utf8.push(0xff);
    let credential = AwsCredential::new(VECTOR_AKID, not_utf8, None::<&[u8]>, "account-a")
        .expect("construction accepts arbitrary secret bytes");
    // Signing refuses: a lossy key would silently alter the derivation and
    // fail only at AWS-side verification.
    let audit = expect_denied(plan.sign(
        &lease,
        &attempt,
        &credential,
        vector_timestamp(),
        POST_FORM_BODY,
    ));
    assert_eq!(audit.reason(), AwsDenyClass::InvalidCredential);
}

#[test]
fn attempt_drift_refuses_with_named_dimensions() {
    let spec = spec_post_form();
    let plan = AwsSigningPlan::new(
        &spec,
        "service",
        "us-east-1",
        "account-a",
        HeaderProfile::Standard,
        None,
    )
    .expect("plan");
    let lease = admit(&spec, &attempt_post(&spec));

    // Method drift.
    let wrong_method = HttpAttempt::new(
        "PUT",
        spec.path(),
        Scheme::Tls,
        spec.endpoint().host(),
        spec.endpoint().host(),
        spec.resource().clone(),
        Some(16),
        vec![],
    )
    .expect("attempt");
    let audit = expect_denied(plan.sign(
        &lease,
        &wrong_method,
        &vector_credential(),
        vector_timestamp(),
        b"",
    ));
    assert_eq!(audit.reason(), AwsDenyClass::AttemptDrift);

    // Resource drift.
    let other_resource = Resource::new("payments", "account-a", "other").expect("other resource");
    let wrong_resource = HttpAttempt::new(
        "POST",
        spec.path(),
        Scheme::Tls,
        spec.endpoint().host(),
        spec.endpoint().host(),
        other_resource,
        Some(16),
        vec![],
    )
    .expect("attempt");
    let audit = expect_denied(plan.sign(
        &lease,
        &wrong_resource,
        &vector_credential(),
        vector_timestamp(),
        b"",
    ));
    assert_eq!(audit.reason(), AwsDenyClass::AttemptDrift);

    // Alternate host.
    let wrong_host = HttpAttempt::new(
        "POST",
        spec.path(),
        Scheme::Tls,
        "collector.example.com",
        spec.endpoint().host(),
        spec.resource().clone(),
        Some(16),
        vec![],
    )
    .expect("attempt");
    let audit = expect_denied(plan.sign(
        &lease,
        &wrong_host,
        &vector_credential(),
        vector_timestamp(),
        b"",
    ));
    assert_eq!(audit.reason(), AwsDenyClass::AttemptDrift);

    // Plaintext.
    let plaintext = HttpAttempt::new(
        "POST",
        spec.path(),
        Scheme::Plaintext,
        spec.endpoint().host(),
        spec.endpoint().host(),
        spec.resource().clone(),
        Some(16),
        vec![],
    )
    .expect("attempt");
    let audit = expect_denied(plan.sign(
        &lease,
        &plaintext,
        &vector_credential(),
        vector_timestamp(),
        b"",
    ));
    assert_eq!(audit.reason(), AwsDenyClass::AttemptDrift);
}

#[test]
fn approved_host_case_insensitivity_is_the_same_endpoint() {
    let spec = spec_post_form();
    let plan = AwsSigningPlan::new(
        &spec,
        "service",
        "us-east-1",
        "account-a",
        HeaderProfile::Standard,
        None,
    )
    .expect("plan");
    let upper = HttpAttempt::new(
        "POST",
        spec.path(),
        Scheme::Tls,
        "EXAMPLE.AMAZONAWS.COM",
        spec.endpoint().host(),
        spec.resource().clone(),
        Some(POST_FORM_BODY.len() as u64),
        vec![],
    )
    .expect("attempt");
    // Admission accepts the case-insensitive approved host (#26 rule)...
    let _ = admit(&spec, &upper);
    let plain = attempt_post(&spec);
    let lease = admit(&spec, &plain);
    let signed = expect_signed(plan.sign(
        &lease,
        &upper,
        &vector_credential(),
        vector_timestamp(),
        POST_FORM_BODY,
    ));
    // ...and the canonical request always names the approved spelling.
    assert_eq!(signed.host(), "example.amazonaws.com");
}

// ---------------------------------------------------------------------------
// Unsupported variants fail with named classes.
// ---------------------------------------------------------------------------

#[test]
fn unsupported_variants_fail_explicitly() {
    let spec = spec_post_form();
    let plan = AwsSigningPlan::new(
        &spec,
        "service",
        "us-east-1",
        "account-a",
        HeaderProfile::Standard,
        None,
    )
    .expect("plan");
    assert_eq!(plan.sign_streaming(), AwsSigningError::StreamingUnsupported);
    assert_eq!(plan.sign_presign(), AwsSigningError::PresignUnsupported);
    assert_eq!(plan.sign_region_set(), AwsSigningError::SigV4aUnsupported);
    assert_eq!(
        plan.sign_query_operation(),
        AwsSigningError::QueryOpsUnsupported
    );
    assert_eq!(
        plan.sign_custom_headers(),
        AwsSigningError::CustomHeadersUnsupported
    );
    assert!(!AwsSigningPlan::unsigned_payload_supported());
    // Each refusal names its own class, never a shared catch-all.
    for (error, class) in [
        (plan.sign_streaming(), AwsDenyClass::StreamingUnsupported),
        (plan.sign_presign(), AwsDenyClass::PresignUnsupported),
        (plan.sign_region_set(), AwsDenyClass::SigV4aUnsupported),
        (
            plan.sign_query_operation(),
            AwsDenyClass::QueryOpsUnsupported,
        ),
        (
            plan.sign_custom_headers(),
            AwsDenyClass::CustomHeadersUnsupported,
        ),
    ] {
        assert_eq!(error.denial_class(), class);
        // The Display text names the class and the constant detail.
        assert!(error.to_string().contains("Unsupported"), "{error}");
    }
}

#[test]
fn plan_shape_failures_refuse() {
    let spec = spec_post_form();
    for (service, region, account) in [
        ("SERVICE", "us-east-1", "account-a"), // uppercase service
        ("service", "US-EAST-1", "account-a"), // uppercase region
        ("", "us-east-1", "account-a"),        // empty service
        ("service", "", "account-a"),          // empty region
        ("service", "us-east-1", "BAD ACCT"),  // invalid account token
        ("service", "us-east-1", ""),          // empty account
    ] {
        let result = AwsSigningPlan::new(
            &spec,
            service,
            region,
            account,
            HeaderProfile::Standard,
            None,
        );
        assert!(
            result.is_err(),
            "plan for ({service},{region},{account}) must refuse"
        );
    }
    // Failed content-type token.
    assert!(
        AwsSigningPlan::new(
            &spec,
            "service",
            "us-east-1",
            "account-a",
            HeaderProfile::Standard,
            Some("")
        )
        .is_err()
    );
}

// ---------------------------------------------------------------------------
// Redaction: no secret in any output surface.
// ---------------------------------------------------------------------------

#[test]
fn secret_material_never_reaches_any_output_surface() {
    let spec = spec_post_form();
    let plan = AwsSigningPlan::new(
        &spec,
        "service",
        "us-east-1",
        "account-a",
        HeaderProfile::PayloadBound,
        None,
    )
    .expect("plan");
    let attempt = attempt_post(&spec);
    let lease = admit(&spec, &attempt);
    let signed = expect_signed(plan.sign(
        &lease,
        &attempt,
        &vector_credential(),
        vector_timestamp(),
        POST_FORM_BODY,
    ));

    // Debug of the signed request carries header NAMES and the payload hash
    // only — the access key id and the secret never appear.
    let debug = format!("{signed:?}");
    assert!(!debug.contains(VECTOR_AKID));
    // (A length count is meaningless to redact-check anyway; what matters
    // is that neither the key id nor any secret byte covers the surface.)
    assert!(!debug.contains("secret_key_bytes"));
    assert!(!debug.contains("wJalrXUtnFEMI"));

    // The Authorization header is public by SigV4 definition, but it must
    // never include the secret, the session token, or any raw key part.
    let authorization = signed.authorization_header().unwrap();
    assert!(!authorization.contains("wJalrXUtnFEMI"));

    // The credential handle's Debug is itself redacted.
    let cred_debug = format!("{:?}", vector_credential());
    assert!(!cred_debug.contains(VECTOR_AKID));
    assert!(!cred_debug.contains("wJalrXUtnFEMI"));

    // Audit summaries name the scope and account, never secrets.
    let audit = expect_denied(plan.sign(
        &lease,
        &wrong_attempt_for_host(&spec),
        &vector_credential(),
        vector_timestamp(),
        POST_FORM_BODY,
    ));
    let summary = audit.redacted_summary();
    assert!(!summary.contains("wJalrXUtnFEMI"));
    assert!(summary.contains("service=service"));
    assert!(summary.contains("region=us-east-1"));
    assert!(summary.contains("account=account-a"));
}

fn wrong_attempt_for_host(spec: &ConnectorSpec) -> HttpAttempt {
    HttpAttempt::new(
        "POST",
        spec.path(),
        Scheme::Tls,
        "collector.example.com",
        spec.endpoint().host(),
        spec.resource().clone(),
        Some(16),
        vec![],
    )
    .expect("attempt")
}

// ---------------------------------------------------------------------------
// Unsupported URI shapes: the official get-utf8 / get-space vectors are the
// boundary — the connector grammar refuses them before any plan can exist.
// ---------------------------------------------------------------------------

#[test]
fn unsupported_uri_shapes_refuse_at_the_grammar() {
    // The official suite's get-utf8 vector (its path requires SigV4
    // encoding) and same-class space-bearing paths are outside the literal
    // URI discipline: the connector grammar refuses them, so no signing
    // plan can be constructed for them.
    let get_utf8_path = "/ CharSequenceReader as as as as as the /ሶ"; // utf8-bearing
    let get_space_path = "/ spaces  here";
    for path in [get_utf8_path, get_space_path] {
        let result = ConnectorSpec::new(
            "payments",
            Endpoint::new("example.amazonaws.com", 443).expect("endpoint"),
            HttpMethod::Get,
            path,
            resource(),
            200,
            1024,
            4096,
            Duration::from_millis(500),
            2,
            CredentialRef::new("cred:aws:read:token").expect("credential"),
        );
        assert!(result.is_err(), "path {path:?} must refuse at the grammar");
        // And nothing existed to sign: the credential plan never sees these.
    }
}
