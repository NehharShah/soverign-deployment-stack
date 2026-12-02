#![forbid(unsafe_code)]
//! Acceptance tests for issue #52: cosign verification-policy
//! evaluation — the configured signer, issuer, artifact digest and
//! freshness policy are all enforced; wrong signer, wrong artifact,
//! expired evidence and missing signatures deny.

use sovereign::cosign::{Freshness, MAX_STATEMENTS, TrustPolicy, verify, verify_one};
use sovereign::oci::Digest;

const ARTIFACT: &str = "sha256:3a1f00c2a5b32249abd43ad2bb2b77a1c9054b1d5d0e2a41b7f8ee7cbbdb0e11";
const OTHER: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

fn statement(digest: &str, identity: &str, issuer: &str, timestamp: Option<&str>) -> Vec<u8> {
    let optional = match timestamp {
        Some(ts) => format!(r#"{{"timestamp":"{ts}"}}"#),
        None => "{}".to_owned(),
    };
    // cosign verify emits an ARRAY of statements; one element here. The
    // signer identity is the docker-reference claim.
    format!(
        r#"[{{"critical":{{"identity":{{"docker-reference":"{identity}"}},
        "issuer":"{issuer}","image":{{"docker-manifest-digest":"{digest}"}}}},
        "optional":{optional}}}]"#
    )
    .into_bytes()
}

fn policy_with(freshness: Freshness) -> TrustPolicy {
    TrustPolicy::new(
        "registry/acme/payments",
        "https://token.actions.githubusercontent.com",
        Digest::parse(ARTIFACT).expect("artifact digest"),
        freshness,
    )
    .expect("policy")
}

// ---------------------------------------------------------------------------
// The acceptance matrix: every named denial fires; the honest path works.
// ---------------------------------------------------------------------------

#[test]
fn wrong_signer_wrong_artifact_and_expired_evidence_deny() {
    let policy = policy_with(Freshness::MaxAgeSeconds(600));
    let now = 1_800_000_000;
    // Wrong artifact: a perfectly signed other image is never usable.
    assert_eq!(
        verify_one(
            &statement(
                OTHER,
                "registry/acme/payments",
                "https://token.actions.githubusercontent.com",
                Some("1800000000"),
            ),
            &policy,
            now,
        )
        .err(),
        Some(sovereign::cosign::CosignError::WrongArtifact)
    );
    // Wrong signer.
    assert_eq!(
        verify_one(
            &statement(
                ARTIFACT,
                "registry/evil/payments",
                "https://token.actions.githubusercontent.com",
                Some("1800000000")
            ),
            &policy,
            now,
        )
        .err(),
        Some(sovereign::cosign::CosignError::WrongIdentity)
    );
    // Wrong issuer.
    assert_eq!(
        verify_one(
            &statement(
                ARTIFACT,
                "registry/acme/payments",
                "https://evil.example/token",
                Some("1800000000")
            ),
            &policy,
            now,
        )
        .err(),
        Some(sovereign::cosign::CosignError::WrongIssuer)
    );
    // Expired evidence: just past the bound.
    assert_eq!(
        verify_one(
            &statement(
                ARTIFACT,
                "registry/acme/payments",
                "https://token.actions.githubusercontent.com",
                Some("1799993999")
            ),
            &policy,
            now,
        )
        .err(),
        Some(sovereign::cosign::CosignError::ExpiredEvidence)
    );
    // A timestamp in the future also denies (cannot backdate).
    assert_eq!(
        verify_one(
            &statement(
                ARTIFACT,
                "registry/acme/payments",
                "https://token.actions.githubusercontent.com",
                Some("1800000001")
            ),
            &policy,
            now,
        )
        .err(),
        Some(sovereign::cosign::CosignError::ExpiredEvidence)
    );
    // The boundary is inclusive: age exactly the bound passes.
    let verification = verify_one(
        &statement(
            ARTIFACT,
            "registry/acme/payments",
            "https://token.actions.githubusercontent.com",
            Some("1799999400"),
        ),
        &policy,
        now,
    )
    .expect("within the freshness bound");
    assert_eq!(verification.statements()[0].age_seconds(), Some(600));
    assert!(verification.satisfied());
    assert_eq!(verification.staleness(), "evaluated-under-freshness-bound");
}

#[test]
fn missing_signature_and_missing_timestamp_deny() {
    // Missing signature: no evidence, or a document with zero
    // statements, denies.
    let policy = policy_with(Freshness::Offline);
    assert_eq!(
        verify(&[], &policy, 0).err(),
        Some(sovereign::cosign::CosignError::MissingSignature)
    );
    assert_eq!(
        verify_one(b"[]", &policy, 0).err(),
        Some(sovereign::cosign::CosignError::MissingSignature)
    );
    // Freshness mode without a parseable timestamp in the statement.
    let freshness = policy_with(Freshness::MaxAgeSeconds(600));
    assert_eq!(
        verify_one(
            &statement(
                ARTIFACT,
                "registry/acme/payments",
                "https://token.actions.githubusercontent.com",
                None
            ),
            &freshness,
            0
        )
        .err(),
        Some(sovereign::cosign::CosignError::MissingTimestamp)
    );
}

#[test]
fn offline_mode_records_unknown_staleness_never_silently_fresh() {
    let policy = policy_with(Freshness::Offline);
    let verification = verify_one(
        &statement(
            ARTIFACT,
            "registry/acme/payments",
            "https://token.actions.githubusercontent.com",
            None,
        ),
        &policy,
        0,
    )
    .expect("offline verification");
    assert!(verification.satisfied());
    assert_eq!(verification.statements()[0].age_seconds(), None);
    assert_eq!(verification.staleness(), "offline-staleness-unknown");
}

// ---------------------------------------------------------------------------
// Statement strictness: unknown claims, duplicates, malformed shapes.
// ---------------------------------------------------------------------------

#[test]
fn malformed_and_smuggled_statements_refuse() {
    let policy = policy_with(Freshness::Offline);
    let base = statement(
        ARTIFACT,
        "registry/acme/payments",
        "https://token.actions.githubusercontent.com",
        None,
    );
    let cases: Vec<(Vec<u8>, String)> = vec![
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
        // Unknown field in the optional block (no silent annotation
        // passthrough).
        (
            String::from_utf8(base.clone())
                .unwrap()
                .replace(
                    "\"optional\":{}",
                    "\"optional\":{\"custom-claim\":\"anything\"}",
                )
                .into_bytes(),
            "optional".to_owned(),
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
        (
            statement(
                "latest",
                "registry/acme/payments",
                "https://token.actions.githubusercontent.com",
                None,
            ),
            "digest".to_owned(),
        ),
        // Statement root is not an object-array.
        (br#"{"critical":{}}"#.to_vec(), "root".to_owned()),
    ];
    for (bytes, label) in cases {
        assert!(
            verify_one(&bytes, &policy, 0).is_err(),
            "statement ({label}) must refuse"
        );
    }
    // Over the statement-count bound.
    let evidence: Vec<&[u8]> = itertools_free(MAX_STATEMENTS + 1);
    assert!(verify(&evidence, &policy, 0).is_err());
}

fn itertools_free(count: usize) -> Vec<&'static [u8]> {
    (0..count).map(|_| BASE_STATEMENT).collect()
}

const BASE_STATEMENT: &[u8] = br#"[{"critical":{"identity":{"docker-reference":"registry/acme/payments"},"issuer":"https://token.actions.githubusercontent.com","image":{"docker-manifest-digest":"sha256:3a1f00c2a5b32249abd43ad2bb2b77a1c9054b1d5d0e2a41b7f8ee7cbbdb0e11"}},"optional":{}}]"#;

// ---------------------------------------------------------------------------
// Multi-statement evidence: one bad clause denies the whole set.
// ---------------------------------------------------------------------------

#[test]
fn one_bad_statement_denies_the_whole_evidence_set() {
    let policy = policy_with(Freshness::Offline);
    let good = BASE_STATEMENT;
    let bad = statement(
        OTHER,
        "registry/acme/payments",
        "https://token.actions.githubusercontent.com",
        None,
    );
    assert_eq!(
        verify(&[good, &bad], &policy, 0).err(),
        Some(sovereign::cosign::CosignError::WrongArtifact),
        "a conforming statement elsewhere cannot smuggle a pass past a bad one"
    );
    // Order-independence: bad first also denies.
    assert_eq!(
        verify(&[&bad, good], &policy, 0).err(),
        Some(sovereign::cosign::CosignError::WrongArtifact)
    );
}

// ---------------------------------------------------------------------------
// Policy validation.
// ---------------------------------------------------------------------------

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
    // A policy bound to another digest is a different policy: the
    // accessor exposes the exact requirement.
    let policy = policy_with(Freshness::Offline);
    assert_eq!(policy.required_digest().digest_string(), ARTIFACT);
}
