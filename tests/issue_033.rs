#![forbid(unsafe_code)]
//! Acceptance tests for issue #33: S3 bucket/prefix/operation capability
//! narrowing over the #32 SigV4 adapter. Only the declared bucket (parsed
//! from the pinned virtual-hosted endpoint), the declared key prefix, the
//! declared get/put operation and the declared size budget are reachable;
//! traversal/encoding, alternate buckets/access points, delete/list and
//! oversized objects all refuse.

use sovereign::authority::Resource;
use sovereign::aws::{AwsCredential, SigningTimestamp};
use sovereign::connector::{
    AdmitOutcome, ConnectorSpec, CredentialRef, Endpoint, HttpAttempt, HttpMethod,
    RestrictedConnector, Scheme,
};
use sovereign::s3::{DenyClass as S3DenyClass, S3Capability, S3Operation, S3SigningError};
use std::time::{Duration, Instant};

const REGION: &str = "us-east-1";
const HOST: &str = "demo-bucket.s3.us-east-1.amazonaws.com";
const PREFIX: &str = "/exports/2026/";
const BUDGET_BYTES: u64 = 1024;

fn resource() -> Resource {
    Resource::new("payments", "account-a", "exports").expect("resource")
}

fn vector_credential() -> AwsCredential {
    AwsCredential::new(
        "AKIDEXAMPLE",
        b"wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".to_vec(),
        None::<&[u8]>,
        "account-a",
    )
    .expect("credential")
}

fn vector_timestamp() -> SigningTimestamp {
    SigningTimestamp {
        epoch_secs: 1_761_930_000,
    }
}

fn get_spec() -> ConnectorSpec {
    let credential = CredentialRef::new("cred:s3:read:token").expect("credential");
    ConnectorSpec::new(
        "payments",
        Endpoint::new(HOST, 443).expect("endpoint"),
        HttpMethod::Get,
        "/exports/2026/report.bin",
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

fn put_spec() -> ConnectorSpec {
    let credential = CredentialRef::new("cred:s3:write:token").expect("credential");
    ConnectorSpec::new(
        "payments",
        Endpoint::new(HOST, 443).expect("endpoint"),
        HttpMethod::Put,
        "/exports/2026/report.bin",
        resource(),
        200,
        4096,
        4096,
        Duration::from_millis(500),
        2,
        credential,
    )
    .expect("spec")
}

fn get_capability() -> S3Capability {
    S3Capability::new(
        &get_spec(),
        S3Operation::GetObject,
        REGION,
        "account-a",
        PREFIX,
    )
    .expect("capability")
}

fn put_capability() -> S3Capability {
    S3Capability::new(
        &put_spec(),
        S3Operation::PutObject {
            max_object_bytes: BUDGET_BYTES,
        },
        REGION,
        "account-a",
        PREFIX,
    )
    .expect("capability")
}

fn attempt_for(spec: &ConnectorSpec, target: &str, request_bytes: Option<u64>) -> HttpAttempt {
    HttpAttempt::new(
        match spec.method() {
            HttpMethod::Get => "GET",
            HttpMethod::Put => "PUT",
            _ => "GET",
        },
        target,
        Scheme::Tls,
        spec.endpoint().host(),
        spec.endpoint().host(),
        spec.resource().clone(),
        request_bytes,
        vec![],
    )
    .expect("well-formed attempt frame")
}

fn admit(spec: &ConnectorSpec, attempt: &HttpAttempt) -> sovereign::connector::Lease {
    let mut connector = RestrictedConnector::new(spec.clone());
    match connector.admit(attempt) {
        AdmitOutcome::Admitted { lease, .. } => lease,
        AdmitOutcome::Denied { error, .. } => panic!("expected admission, got {error:?}"),
    }
}

fn expect_error(
    result: Result<sovereign::aws::SignedAwsRequest, S3SigningError>,
) -> S3SigningError {
    match result {
        Err(error) => error,
        Ok(request) => panic!("expected refusal, got a signed request for {request:?}"),
    }
}

// ---------------------------------------------------------------------------
// Happy paths: allowed get/put within exact bucket/key constraints and the
// size budget.
// ---------------------------------------------------------------------------

#[test]
fn allowed_get_signs_with_bucket_pinned_host() {
    let capability = get_capability();
    let spec = get_spec();
    let attempt = attempt_for(&spec, "/exports/2026/report.bin", None);
    let lease = admit(&spec, &attempt);
    let request = capability
        .authorize_and_sign(
            &lease,
            &attempt,
            &vector_credential(),
            vector_timestamp(),
            b"",
        )
        .expect("allowed get must sign");
    // The signed request is bound to the exact bucket endpoint.
    assert_eq!(request.host(), HOST);
    // S3 signs the payload hash (PayloadBound profile) and the bucket host.
    let names: Vec<&str> = request.headers().iter().map(|(n, _)| n.as_str()).collect();
    assert!(names.contains(&"authorization"));
    assert!(names.contains(&"x-amz-date"));
    assert!(names.contains(&"x-amz-content-sha256"));
    // The payload hash is the full hash of the (empty) body — never a
    // streaming placeholder.
    assert!(request.payload_hash().starts_with("e3b0c44298fc1c14")); // sha256("")[0..]
}

#[test]
fn allowed_put_within_budget_signs() {
    let capability = put_capability();
    let spec = put_spec();
    let body = vec![b'x'; BUDGET_BYTES as usize]; // exactly the budget
    let target = "/exports/2026/report.bin";
    let attempt = attempt_for(&spec, target, Some(body.len() as u64));
    let lease = admit(&spec, &attempt);
    let request = capability
        .authorize_and_sign(
            &lease,
            &attempt,
            &vector_credential(),
            vector_timestamp(),
            &body,
        )
        .expect("allowed put must sign");
    assert_eq!(request.host(), HOST);
    // The signed content-length is the declared budget edge (aturated by
    // the #32 payload binding).
    let content_length = request
        .headers()
        .iter()
        .find(|(n, _)| n == "content-length")
        .map(|(_, v)| v.clone());
    assert_eq!(content_length.as_deref(), Some("1024"));
}

// ---------------------------------------------------------------------------
// Size budget refusals.
// ---------------------------------------------------------------------------

#[test]
fn oversized_put_object_refuses() {
    let capability = put_capability();
    let spec = put_spec();
    let attempt = attempt_for(&spec, "/exports/2026/report.bin", Some(BUDGET_BYTES + 1));
    let lease = admit(&spec, &attempt);
    let error = expect_error(capability.authorize_and_sign(
        &lease,
        &attempt,
        &vector_credential(),
        vector_timestamp(),
        &[],
    ));
    assert_eq!(error, S3SigningError::OversizedObject);
    assert_eq!(error.denial_class(), S3DenyClass::OversizedObject);
}

// ---------------------------------------------------------------------------
// Prefix containment + traversal/encoding refusals.
// ---------------------------------------------------------------------------

#[test]
fn prefix_inside_subkeys_are_authorized() {
    for key in [
        "/exports/2026/a",
        "/exports/2026/a-wilder~path_1/file.name",
        "/exports/2026/very/deep/segments/file",
    ] {
        // Only targets the spec admitted can flow; the spec's literal path
        // is report.bin, so drive the gate directly for the others via a
        // fresh spec for that key (capability prefix containment itself is
        // what is under test; admission owns the literal match).
        let credential = CredentialRef::new("cred:s3:read:token").expect("credential");
        let key_spec = ConnectorSpec::new(
            "payments",
            Endpoint::new(HOST, 443).expect("endpoint"),
            HttpMethod::Get,
            key,
            resource(),
            200,
            1024,
            4096,
            Duration::from_millis(500),
            2,
            credential,
        )
        .expect("key spec");
        let capability_for_key = S3Capability::new(
            &key_spec,
            S3Operation::GetObject,
            REGION,
            "account-a",
            PREFIX,
        )
        .expect("capability for key");
        let key_attempt = attempt_for(&key_spec, key, None);
        let key_lease = admit(&key_spec, &key_attempt);
        let request = capability_for_key
            .authorize_and_sign(
                &key_lease,
                &key_attempt,
                &vector_credential(),
                vector_timestamp(),
                b"",
            )
            .unwrap_or_else(|e| panic!("key {key} inside prefix must sign, got {e:?}"));
        assert_eq!(request.host(), HOST);
    }
}

#[test]
fn keys_outside_the_prefix_refuse() {
    // The attempt target is pinned to the spec's literal path by #32's
    // drift revalidation, so prefix escapes show up either as TargetDrift
    // (via the signing layer) or KeyOutsidePrefix (this layer). Prove the
    // capability layer refuses a drift-free prefix escape directly: a
    // request whose target is inside the *spec* but outside the *prefix*
    // cannot exist (the spec path is the capability's own prefix content),
    // so the boundary is exercised at capability construction: a spec path
    // outside the prefix refuses to ever become a capability.
    let outside = ConnectorSpec::new(
        "payments",
        Endpoint::new(HOST, 443).expect("endpoint"),
        HttpMethod::Get,
        "/elsewhere/object",
        resource(),
        200,
        1024,
        4096,
        Duration::from_millis(500),
        2,
        CredentialRef::new("cred:s3:read:token").expect("credential"),
    )
    .expect("spec");
    let error = S3Capability::new(
        &outside,
        S3Operation::GetObject,
        REGION,
        "account-a",
        PREFIX,
    )
    .unwrap_err();
    assert_eq!(error, S3SigningError::KeyOutsidePrefix);
}

#[test]
fn traversal_and_encoding_targets_refuse() {
    let capability = get_capability();
    let spec = get_spec();
    let lease = admit(&spec, &attempt_for(&spec, "/exports/2026/report.bin", None));
    for target in [
        "..",                          // connector grammar: not a path
        "/exports/2026/../2025/x.bin", // dot-dot climb (grammar)
        "/exports/%2e%2e/other",       // percent-encoded traversal
        "/exports/../../secret",       // double traversal
        "/exports/2026/report.bin\\x", // backslash normalization
        "/exports//2026/report.bin",   // doubled slash
    ] {
        // Construction first (the guest frame may be rejected outright)…
        let built = HttpAttempt::new(
            "GET",
            target,
            Scheme::Tls,
            spec.endpoint().host(),
            spec.endpoint().host(),
            spec.resource().clone(),
            None,
            vec![],
        );
        match built {
            Err(_) => {}
            Ok(attempt) => {
                // …else the capability layer's key grammar refuses it
                // (admission would refuse it as a non-literal target too).
                let error = capability.authorize_and_sign(
                    &lease,
                    &attempt,
                    &vector_credential(),
                    vector_timestamp(),
                    b"",
                );
                let error = match error {
                    Err(e) => e,
                    Ok(_) => panic!("traversal target {target:?} must never sign"),
                };
                assert!(
                    matches!(
                        error,
                        S3SigningError::KeyGrammar | S3SigningError::Signing(_)
                    ),
                    "for {target:?}: {error:?}"
                );
                let _ = &lease;
            }
        }
    }
    let _ = Instant::now();
}

// ---------------------------------------------------------------------------
// Alternate bucket / access-point / path-style / region refusals.
// ---------------------------------------------------------------------------

#[test]
fn alternate_bucket_host_refuses() {
    // A capability (and its signing plan) is bound to the approved host;
    // an attempt naming another bucket's virtual host is refused.
    let capability = get_capability();
    let spec = get_spec();
    let lease = admit(&spec, &attempt_for(&spec, "/exports/2026/report.bin", None));
    let other_bucket = HttpAttempt::new(
        "GET",
        spec.path(),
        Scheme::Tls,
        "other-bucket.s3.us-east-1.amazonaws.com",
        spec.endpoint().host(),
        spec.resource().clone(),
        None,
        vec![],
    )
    .expect("attempt");
    let error = expect_error(capability.authorize_and_sign(
        &lease,
        &other_bucket,
        &vector_credential(),
        vector_timestamp(),
        b"",
    ));
    // The refusal surfaces through the #32 drift classes (endpoint).
    assert!(matches!(
        error,
        S3SigningError::Signing(sovereign::aws::AwsSigningError::AttemptDrift { .. })
    ));
}

#[test]
fn slash_less_prefixes_are_segment_bounded() {
    // A slash-less prefix (a key-name prefix, not a directory) must not
    // leak sibling prefixes: "/2026" authorizes "/2026/report..." and
    // nothing below "/2026sibling/...". (Fresh-review finding F1.)
    let credential = CredentialRef::new("cred:s3:read:token").expect("credential");
    let spec = ConnectorSpec::new(
        "payments",
        Endpoint::new(HOST, 443).expect("endpoint"),
        HttpMethod::Get,
        "/2026/report",
        Resource::new("payments", "account-a", "exports").expect("r"),
        200,
        1024,
        4096,
        Duration::from_millis(500),
        2,
        credential,
    )
    .expect("spec");
    let capability = S3Capability::new(&spec, S3Operation::GetObject, REGION, "account-a", "/2026")
        .expect("capability");
    let lease = admit(&spec, &attempt_for(&spec, "/2026/report", None));
    // Own-tree keys sign.
    let request = capability
        .authorize_and_sign(
            &lease,
            &attempt_for(&spec, "/2026/report", None),
            &vector_credential(),
            vector_timestamp(),
            b"",
        )
        .expect("own-tree key must sign");
    assert_eq!(request.host(), HOST);

    // A spec path in a sibling prefix can never become this capability.
    let sibling = ConnectorSpec::new(
        "payments",
        Endpoint::new(HOST, 443).expect("endpoint"),
        HttpMethod::Get,
        "/2026sibling/secret",
        resource(),
        200,
        1024,
        4096,
        Duration::from_millis(500),
        2,
        CredentialRef::new("cred:s3:read:token").expect("credential"),
    )
    .expect("sibling spec");
    let error = S3Capability::new(
        &sibling,
        S3Operation::GetObject,
        REGION,
        "account-a",
        "/2026",
    )
    .unwrap_err();
    assert_eq!(error, S3SigningError::KeyOutsidePrefix);
}

#[test]
fn bucket_root_prefix_and_empty_key_refuse() {
    let credential = CredentialRef::new("cred:s3:read:token").expect("credential");
    // The whole-bucket "/" prefix (list-shaped GET forms at the root) is
    // not a capability this layer declares.
    let root_spec = ConnectorSpec::new(
        "payments",
        Endpoint::new(HOST, 443).expect("endpoint"),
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
    .expect("root spec");
    assert!(matches!(
        S3Capability::new(&root_spec, S3Operation::GetObject, REGION, "account-a", "/")
            .unwrap_err(),
        S3SigningError::KeyGrammar
    ));
    // The empty key ("//") refuses as a key path.
    let object_spec = ConnectorSpec::new(
        "payments",
        Endpoint::new(HOST, 443).expect("endpoint"),
        HttpMethod::Get,
        "/exports/2026/report.bin",
        resource(),
        200,
        1024,
        4096,
        Duration::from_millis(500),
        2,
        CredentialRef::new("cred:s3:read:token").expect("credential"),
    )
    .expect("spec");
    let capability = S3Capability::new(
        &object_spec,
        S3Operation::GetObject,
        REGION,
        "account-a",
        PREFIX,
    )
    .expect("capability");
    // An attempt on the bucket-root path cannot even be constructed through
    // grammar-conform channels; drive the layer for the empty key directly.
    let lease = admit(
        &object_spec,
        &attempt_for(&object_spec, "/exports/2026/report.bin", None),
    );
    let root_attempt = HttpAttempt::new(
        "GET",
        "/",
        Scheme::Tls,
        object_spec.endpoint().host(),
        object_spec.endpoint().host(),
        object_spec.resource().clone(),
        None,
        vec![],
    )
    .expect("root attempt frame");
    let error = expect_error(capability.authorize_and_sign(
        &lease,
        &root_attempt,
        &vector_credential(),
        vector_timestamp(),
        b"",
    ));
    assert!(matches!(
        error,
        S3SigningError::KeyGrammar | S3SigningError::Signing(_)
    ));
}

#[test]
fn undeclared_put_size_refuses() {
    // A PUT capability with a zero budget: an undeclared-size attempt
    // (S3 zero-byte object semantics) is refused, not silently signed.
    let spec = ConnectorSpec::new(
        "payments",
        Endpoint::new(HOST, 443).expect("endpoint"),
        HttpMethod::Put,
        "/exports/2026/report.bin",
        resource(),
        200,
        1024,
        4096,
        Duration::from_millis(500),
        2,
        CredentialRef::new("cred:s3:write:token").expect("credential"),
    )
    .expect("spec");
    let capability = S3Capability::new(
        &spec,
        S3Operation::PutObject {
            max_object_bytes: 0,
        },
        REGION,
        "account-a",
        PREFIX,
    )
    .expect("capability");
    let attempt = HttpAttempt::new(
        "PUT",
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
    let error = expect_error(capability.authorize_and_sign(
        &lease,
        &attempt,
        &vector_credential(),
        vector_timestamp(),
        b"",
    ));
    assert_eq!(error, S3SigningError::UndeclaredPutSize);
    assert_eq!(error.denial_class(), S3DenyClass::UndeclaredPutSize);
    // A declared zero-byte PUT within the zero budget still fits the rule
    // chain (declared 0 <= budget 0): assert it signs rather than trips the
    // size classes — but the S3 gate's prefix/grammar checks run first, so
    // the happy edge belongs to the budget compare specifically.
    let zero_attempt = HttpAttempt::new(
        "PUT",
        spec.path(),
        Scheme::Tls,
        spec.endpoint().host(),
        spec.endpoint().host(),
        spec.resource().clone(),
        Some(0),
        vec![],
    )
    .expect("attempt");
    let zero_lease = admit(&spec, &zero_attempt);
    let result = capability.authorize_and_sign(
        &zero_lease,
        &zero_attempt,
        &vector_credential(),
        vector_timestamp(),
        b"",
    );
    assert!(
        result.is_ok(),
        "declared zero <= budget zero must sign: {result:?}"
    );
}

#[test]
fn access_point_and_path_style_and_accelerate_endpoints_refuse_at_construction() {
    for host in [
        "demo-bucket.s3-accesspoint.us-east-1.amazonaws.com", // access point alias
        "s3.us-east-1.amazonaws.com",                         // path-style
        "s3.amazonaws.com",                                   // legacy global
        "demo-bucket.s3-accelerate.amazonaws.com",            // accelerate
        "demo-bucket.s3-eu-west-1.amazonaws.com",             // other region
        "demo-bucket.s3.dualstack.us-east-1.amazonaws.com",   // dualstack
        "demo-bucket..s3.us-east-1.amazonaws.com",            // malformed
        "192.168.1.1",                                        // IP literal
    ] {
        // Some hosts are refused even earlier, at the endpoint grammar; a
        // host whose spec cannot exist can never become a capability.
        let Ok(endpoint) = Endpoint::new(host, 443) else {
            continue;
        };
        let spec_result = ConnectorSpec::new(
            "payments",
            endpoint,
            HttpMethod::Get,
            "/exports/2026/report.bin",
            resource(),
            200,
            1024,
            4096,
            Duration::from_millis(500),
            2,
            CredentialRef::new("cred:s3:read:token").expect("credential"),
        );
        let Ok(spec) = spec_result else { continue };
        let error = S3Capability::new(&spec, S3Operation::GetObject, REGION, "account-a", PREFIX)
            .unwrap_err();
        assert_eq!(
            error,
            S3SigningError::UnsupportedEndpoint {
                detail: "not-a-virtual-hosted-bucket-endpoint"
            },
            "for host {host}"
        );
    }
    // The #26 rule applies before the capability: an uppercase spelling of
    // the approved endpoint is canonicalized to the lower-case endpoint by
    // Endpoint::new (case-insensitive DNS rule) and becomes the same
    // canonical bucket — not a distinct capability.
    let upper = ConnectorSpec::new(
        "payments",
        Endpoint::new("Demo-Bucket.s3.us-east-1.amazonaws.com", 443).expect("endpoint"),
        HttpMethod::Get,
        "/exports/2026/report.bin",
        resource(),
        200,
        1024,
        4096,
        Duration::from_millis(500),
        2,
        CredentialRef::new("cred:s3:read:token").expect("credential"),
    )
    .expect("spec");
    let canonical = S3Capability::new(&upper, S3Operation::GetObject, REGION, "account-a", PREFIX)
        .expect("canonical spelling is the same capability");
    assert_eq!(canonical.bucket(), "demo-bucket");
}

// ---------------------------------------------------------------------------
// Operation narrowing: delete/list refuse; wrong-spec operation refuses.
// ---------------------------------------------------------------------------

#[test]
fn delete_and_list_operations_are_unsupported() {
    let capability = get_capability();
    assert_eq!(
        capability.delete_object(),
        S3SigningError::DeleteUnsupported
    );
    assert_eq!(capability.list_objects(), S3SigningError::ListUnsupported);
    let error = capability.delete_object();
    assert_eq!(error.denial_class(), S3DenyClass::DeleteUnsupported);
}

#[test]
fn mismatched_spec_method_refuses_at_construction() {
    // A PUT spec can never become a Get capability; a DELETE spec can never
    // become any S3 capability.
    let error = S3Capability::new(
        &put_spec(),
        S3Operation::GetObject,
        REGION,
        "account-a",
        PREFIX,
    )
    .unwrap_err();
    assert!(matches!(error, S3SigningError::InvalidCapability { .. }));

    let delete_spec = ConnectorSpec::new(
        "payments",
        Endpoint::new(HOST, 443).expect("endpoint"),
        HttpMethod::Delete,
        "/exports/2026/report.bin",
        resource(),
        204,
        1024,
        1024,
        Duration::from_millis(500),
        2,
        CredentialRef::new("cred:s3:delete:token").expect("credential"),
    )
    .expect("delete spec");
    let error = S3Capability::new(
        &delete_spec,
        S3Operation::GetObject,
        REGION,
        "account-a",
        PREFIX,
    )
    .unwrap_err();
    assert!(matches!(error, S3SigningError::InvalidCapability { .. }));
    let error = S3Capability::new(
        &delete_spec,
        S3Operation::PutObject {
            max_object_bytes: BUDGET_BYTES,
        },
        REGION,
        "account-a",
        PREFIX,
    )
    .unwrap_err();
    assert!(matches!(error, S3SigningError::InvalidCapability { .. }));
}

// ---------------------------------------------------------------------------
// Key grammar/size.
// ---------------------------------------------------------------------------

#[test]
fn invalid_keys_refuse_at_construction() {
    let credential = CredentialRef::new("cred:s3:read:token").expect("credential");
    for path in [
        "/exports/2026/%2e%2e/x", // percent-encoding
        "/exports/2026/../x",     // traversal
        "/exports/2026////x",     // doubled slashes
        "/exports/2026/x/",       // trailing slash
        "/exports/2026/x\\y",     // backslash
    ] {
        let spec = ConnectorSpec::new(
            "payments",
            Endpoint::new(HOST, 443).expect("endpoint"),
            HttpMethod::Get,
            path,
            resource(),
            200,
            1024,
            4096,
            Duration::from_millis(500),
            2,
            credential.clone(),
        );
        match spec {
            Err(_) => {} // connector grammar refuses outright
            Ok(spec) => {
                let error =
                    S3Capability::new(&spec, S3Operation::GetObject, REGION, "account-a", PREFIX)
                        .unwrap_err();
                assert!(
                    matches!(
                        error,
                        S3SigningError::KeyGrammar | S3SigningError::KeyOutsidePrefix
                    ),
                    "for {path:?}: {error:?}"
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Inherited #32 refusals: cross-capability lease, expired lease, account.
// ---------------------------------------------------------------------------

#[test]
fn cross_capability_and_expired_leases_still_refuse() {
    let capability = get_capability();
    let spec = get_spec();
    let attempt = attempt_for(&spec, "/exports/2026/report.bin", None);
    let lease = admit(&spec, &attempt);

    // Another connector's lease.
    let other = ConnectorSpec::new(
        "refunds",
        Endpoint::new("api.cap-b.example.com", 443).expect("endpoint b"),
        HttpMethod::Get,
        "/refunds",
        Resource::new("payments", "account-a", "refunds").expect("resource b"),
        200,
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
            "GET",
            other.path(),
            Scheme::Tls,
            other.endpoint().host(),
            other.endpoint().host(),
            other.resource().clone(),
            None,
            vec![],
        )
        .expect("attempt b"),
    );
    let error = expect_error(capability.authorize_and_sign(
        &lease_b,
        &attempt,
        &vector_credential(),
        vector_timestamp(),
        b"",
    ));
    assert_eq!(error.denial_class(), S3DenyClass::CapabilityMismatch);

    // The correct lease still signs (nothing is poisoned).
    let _ = capability
        .authorize_and_sign(
            &lease,
            &attempt,
            &vector_credential(),
            vector_timestamp(),
            b"",
        )
        .expect("the correct lease still signs");

    // Expired lease (short-deadline twin spec).
    let short = ConnectorSpec::new(
        "payments",
        Endpoint::new(HOST, 443).expect("endpoint"),
        HttpMethod::Get,
        "/exports/2026/report.bin",
        resource(),
        200,
        1024,
        4096,
        Duration::from_millis(2),
        2,
        CredentialRef::new("cred:s3:read:token").expect("credential"),
    )
    .expect("short spec");
    let short_capability =
        S3Capability::new(&short, S3Operation::GetObject, REGION, "account-a", PREFIX)
            .expect("short capability");
    let short_lease = admit(
        &short,
        &attempt_for(&short, "/exports/2026/report.bin", None),
    );
    std::thread::sleep(Duration::from_millis(15));
    let error = expect_error(short_capability.authorize_and_sign(
        &short_lease,
        &attempt_for(&short, "/exports/2026/report.bin", None),
        &vector_credential(),
        vector_timestamp(),
        b"",
    ));
    assert_eq!(error.denial_class(), S3DenyClass::LeaseExpired);
}

#[test]
fn account_mismatch_still_refuses_through_the_capability() {
    let capability = get_capability();
    let spec = get_spec();
    let attempt = attempt_for(&spec, "/exports/2026/report.bin", None);
    let lease = admit(&spec, &attempt);
    let other_credential = AwsCredential::new(
        "AKIDEXAMPLE",
        b"wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".to_vec(),
        None::<&[u8]>,
        "account-b",
    )
    .expect("other credential");
    let error = expect_error(capability.authorize_and_sign(
        &lease,
        &attempt,
        &other_credential,
        vector_timestamp(),
        b"",
    ));
    assert_eq!(error.denial_class(), S3DenyClass::AccountMismatch);
    assert_eq!(capability.account(), "account-a");
}
