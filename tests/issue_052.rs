#![forbid(unsafe_code)]
//! Acceptance tests for issue #52: cosign verification-policy
//! evaluation over the REAL `payload.SimpleContainerImage` shape cosign
//! emits — `critical.type` literal, `critical.identity.docker-reference`
//! as the claimed identity, `critical.image.docker-manifest-digest`,
//! `optional` an open (often `null`) annotation map — with the Fulcio
//! certificate issuer and the integrated (Rekor) timestamp supplied by
//! the trusted adapter, never read from the payload.

use sovereign::cosign::{Freshness, MAX_STATEMENTS, TrustPolicy, verify, verify_one};
use sovereign::oci::Digest;

const ARTIFACT: &str = "sha256:3a1f00c2a5b32249abd43ad2bb2b77a1c9054b1d5d0e2a41b7f8ee7cbbdb0e11";
const OTHER: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
const IDENTITY: &str = "registry/acme/payments";
const ISSUER: &str = "https://token.actions.githubusercontent.com";
const PAYLOAD_TYPE: &str = "cosign container image signature";
const NOW: u64 = 1_800_000_000;

/// A statement exactly as `cosign verify` emits it (one element of the
/// returned array): the required `type` literal, claimed identity,
/// signed digest, and the open optional map — `null` when the signature
/// carries no annotations.
fn statement(digest: &str, identity: &str, annotations: Option<&str>) -> Vec<u8> {
    let optional = match annotations {
        Some(map) => format!("{{{map}}}"),
        None => "null".to_owned(),
    };
    format!(
        r#"[{{"critical":{{"type":"{PAYLOAD_TYPE}","identity":{{"docker-reference":"{identity}"}},
        "image":{{"docker-manifest-digest":"{digest}"}}}},"optional":{optional}}}]"#
    )
    .into_bytes()
}

fn policy_with(freshness: Freshness) -> TrustPolicy {
    TrustPolicy::new(
        IDENTITY,
        ISSUER,
        Digest::parse(ARTIFACT).expect("digest"),
        freshness,
    )
    .expect("policy")
}

fn good() -> Vec<u8> {
    statement(ARTIFACT, IDENTITY, None)
}

#[test]
fn wrong_signer_wrong_artifact_and_expired_evidence_deny() {
    let policy = policy_with(Freshness::MaxAgeSeconds(600));
    // Wrong artifact: a perfectly signed other image is never usable.
    assert_eq!(
        verify_one(
            &statement(OTHER, IDENTITY, None),
            &policy,
            ISSUER,
            Some(NOW - 5),
            NOW
        )
        .err(),
        Some(sovereign::cosign::CosignError::WrongArtifact)
    );
    //Wrong signer: same digest, a different claimed identity.
    assert_eq!(
        verify_one(
            &statement(ARTIFACT, "registry/evil/payments", None),
            &policy,
            ISSUER,
            Some(NOW - 5),
            NOW
        )
        .err(),
        Some(sovereign::cosign::CosignError::WrongIdentity)
    );
    // Wrong issuer: the Fulcio certificate issuer the adapter extracted
    // is not the configured one.
    assert_eq!(
        verify_one(
            &good(),
            &policy,
            "https://evil.example/token",
            Some(NOW - 5),
            NOW
        )
        .err(),
        Some(sovereign::cosign::CosignError::WrongIssuer)
    );
    // Expired evidence: just past the bound.
    assert_eq!(
        verify_one(&good(), &policy, ISSUER, Some(NOW - 601), NOW).err(),
        Some(sovereign::cosign::CosignError::ExpiredEvidence)
    );
    // A timestamp in the future also denies (cannot backdate).
    assert_eq!(
        verify_one(&good(), &policy, ISSUER, Some(NOW + 1), NOW).err(),
        Some(sovereign::cosign::CosignError::ExpiredEvidence)
    );
    // The boundary is inclusive: age exactly the bound passes.
    let verification =
        verify_one(&good(), &policy, ISSUER, Some(NOW - 600), NOW).expect("within bound");
    assert_eq!(verification.statements()[0].age_seconds(), Some(600));
    assert!(verification.satisfied());
    assert_eq!(verification.staleness(), "evaluated-under-freshness-bound");
}

#[test]
fn missing_signature_missing_timestamp_and_adapter_inputs_deny() {
    let policy = policy_with(Freshness::Offline);
    // Missing signature: no evidence, or a zero-statement document.
    assert_eq!(
        verify(&[], &policy, ISSUER, None, 0).err(),
        Some(sovereign::cosign::CosignError::MissingSignature)
    );
    assert_eq!(
        verify_one(b"[]", &policy, ISSUER, None, 0).err(),
        Some(sovereign::cosign::CosignError::MissingSignature)
    );
    // Freshness mode without the integrated timestamp the adapter must
    // supply (Rekor data is outside this module).
    let freshness = policy_with(Freshness::MaxAgeSeconds(600));
    assert_eq!(
        verify_one(&good(), &freshness, ISSUER, None, NOW).err(),
        Some(sovereign::cosign::CosignError::MissingTimestamp)
    );
    // A verification call without the certificate issuer denies too.
    assert_eq!(
        verify_one(&good(), &freshness, "", Some(NOW), NOW).err(),
        Some(sovereign::cosign::CosignError::InvalidPolicy)
    );
}

#[test]
fn offline_mode_records_unknown_staleness_never_silently_fresh() {
    let policy = policy_with(Freshness::Offline);
    let verification = verify_one(&good(), &policy, ISSUER, None, 0).expect("offline");
    assert!(verification.satisfied());
    assert_eq!(verification.statements()[0].age_seconds(), None);
    assert_eq!(verification.staleness(), "offline-staleness-unknown");
}

#[test]
fn real_payload_variants_parse_including_null_annotations() {
    // The exact real-output corner: `optional` marshaled as null (no
    // annotations), plus a signatures-carrying-annotations variant.
    let policy = policy_with(Freshness::Offline);
    for annotations in [None, Some(r#""io.cncf.cosign/signature":"bm90YXJlYWw=""#)] {
        let verification = verify_one(
            &statement(ARTIFACT, IDENTITY, annotations),
            &policy,
            ISSUER,
            None,
            0,
        )
        .expect("real-shape statement");
        assert!(verification.satisfied());
        assert_eq!(verification.staleness(), "offline-staleness-unknown");
    }
}

#[test]
fn malformed_and_smuggled_statements_refuse() {
    let policy = policy_with(Freshness::Offline);
    let base = good();
    let cases: Vec<(Vec<u8>, String)> = vec![
        // Missing the required `type` literal (cosign errors on an
        // unknown payload type; so does the policy evaluator).
        (
            String::from_utf8(base.clone())
                .unwrap()
                .replace(&format!("\"type\":\"{PAYLOAD_TYPE}\","), "")
                .into_bytes(),
            "type-missing".to_owned(),
        ),
        // A attacked type literal.
        (
            String::from_utf8(base.clone())
                .unwrap()
                .replace(PAYLOAD_TYPE, "custom signature")
                .into_bytes(),
            "type-wrong".to_owned(),
        ),
        // Unknown field in the critical block.
        (
            String::from_utf8(base.clone())
                .unwrap()
                .replace("\"identity\"", "\"smuggled\":\"x\",\"identity\"")
                .into_bytes(),
            "critical".to_owned(),
        ),
        // Unknown field inside the identity object.
        (
            String::from_utf8(base.clone())
                .unwrap()
                .replace(
                    "\"docker-reference\"",
                    "\"smuggled\":\"x\",\"docker-reference\"",
                )
                .into_bytes(),
            "identity".to_owned(),
        ),
        // Unknown field inside the image object.
        (
            String::from_utf8(base.clone())
                .unwrap()
                .replace(
                    "\"docker-manifest-digest\"",
                    "\"smuggled\":\"x\",\"docker-manifest-digest\"",
                )
                .into_bytes(),
            "image".to_owned(),
        ),
        // Duplicate keys refuse.
        (
            String::from_utf8(base.clone())
                .unwrap()
                .replace("\"critical\"", "\"critical\":\"x\",\"critical\"")
                .into_bytes(),
            "duplicate".to_owned(),
        ),
        // Non-digest artifact reference.
        (statement("latest", IDENTITY, None), "digest".to_owned()),
        // Annotation values must be strings (open map, typed values).
        (
            statement(ARTIFACT, IDENTITY, Some("\"count\":7")),
            "annotations".to_owned(),
        ),
        // Statement root is not an array.
        (br#"{"critical":{}}"#.to_vec(), "root".to_owned()),
    ];
    for (bytes, label) in cases {
        assert!(
            verify_one(&bytes, &policy, ISSUER, None, 0).is_err(),
            "statement ({label}) must refuse"
        );
    }
    // Over the statement-count bound.
    let evidence: Vec<&[u8]> = itertools_free(MAX_STATEMENTS + 1);
    assert!(verify(&evidence, &policy, ISSUER, None, NOW).is_err());
}

fn itertools_free(count: usize) -> Vec<&'static [u8]> {
    (0..count).map(|_| BASE_STATEMENT).collect()
}

const BASE_STATEMENT: &[u8] = br#"[{"critical":{"type":"cosign container image signature","identity":{"docker-reference":"registry/acme/payments"},"image":{"docker-manifest-digest":"sha256:3a1f00c2a5b32249abd43ad2bb2b77a1c9054b1d5d0e2a41b7f8ee7cbbdb0e11"}},"optional":null}]"#;

#[test]
fn one_bad_statement_denies_the_whole_evidence_set() {
    let policy = policy_with(Freshness::Offline);
    let bad = statement(OTHER, IDENTITY, None);
    assert_eq!(
        verify(&[BASE_STATEMENT, &bad], &policy, ISSUER, None, NOW).err(),
        Some(sovereign::cosign::CosignError::WrongArtifact),
        "a conforming statement elsewhere cannot smuggle a pass past a bad one"
    );
    // Order-independence: bad first also denies.
    assert_eq!(
        verify(&[&bad, BASE_STATEMENT], &policy, ISSUER, None, NOW).err(),
        Some(sovereign::cosign::CosignError::WrongArtifact)
    );
    // Multi-statement documents (cosign emits one statement per
    // signature in one array): EVERY statement must satisfy the policy.
    let mixed = format!(
        "[{},{}]",
        String::from_utf8(BASE_STATEMENT.to_vec())
            .unwrap()
            .trim_matches(|c| c == '[' || c == ']'),
        String::from_utf8(bad.clone())
            .unwrap()
            .trim_matches(|c| c == '[' || c == ']'),
    );
    assert_eq!(
        verify_one(mixed.as_bytes(), &policy, ISSUER, None, NOW).err(),
        Some(sovereign::cosign::CosignError::WrongArtifact),
        "the second statement of one document is evaluated, never ignored"
    );
}

#[test]
fn invalid_policies_refuse() {
    let digest = Digest::parse(ARTIFACT).expect("digest");
    for (identity, issuer) in [("", "issuer"), ("identity", ""), (" ", "issuer")] {
        assert!(
            TrustPolicy::new(identity, issuer, digest.clone(), Freshness::Offline).is_err(),
            "policy {identity:?}/{issuer:?} must refuse"
        );
    }
    assert!(
        TrustPolicy::new("i", "s", digest.clone(), Freshness::MaxAgeSeconds(0)).is_err(),
        "a zero-second freshness bound is malformed"
    );
    let policy = policy_with(Freshness::Offline);
    assert_eq!(policy.required_digest().digest_string(), ARTIFACT);
}
