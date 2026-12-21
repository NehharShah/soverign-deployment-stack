use std::{
    collections::HashSet,
    time::{Duration, SystemTime},
};

use sovereign::evidence::{Claim, ClaimScope, ClaimState, Evidence, ValidationError};

const STATES: [ClaimState; 9] = [
    ClaimState::Proven,
    ClaimState::Verified,
    ClaimState::Enforced,
    ClaimState::Observed,
    ClaimState::Declared,
    ClaimState::Degraded,
    ClaimState::Unknown,
    ClaimState::Unsupported,
    ClaimState::Failed,
];

fn scope() -> ClaimScope {
    ClaimScope::new(
        "workload=checkout; artifact=fixture-v1; policy=fixture-policy-v2",
        "Unapproved operations are rejected",
        "Fixture gateway v1; trusted host; IPv4 test corpus; run 42 only",
    )
    .unwrap()
}

fn timestamp() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)
}

fn evidence() -> Evidence {
    Evidence::new("fixture-harness v1", "reports/run-42.json", timestamp()).unwrap()
}

#[test]
fn all_nine_states_remain_distinct_claims() {
    let claims: HashSet<_> = STATES
        .into_iter()
        .map(|state| Claim::new(state, scope(), Some(evidence())).unwrap())
        .collect();
    assert_eq!(claims.len(), 9);
    for state in STATES {
        assert!(claims.iter().any(|claim| claim.state() == state));
    }
}

#[test]
fn absent_state_defaults_to_unknown() {
    assert_eq!(ClaimState::default(), ClaimState::Unknown);
}

#[test]
fn verified_and_proven_require_evidence() {
    for state in [ClaimState::Verified, ClaimState::Proven] {
        assert_eq!(
            Claim::new(state, scope(), None),
            Err(ValidationError::MissingEvidence { state })
        );
        let claim = Claim::new(state, scope(), Some(evidence())).unwrap();
        assert_eq!(claim.state(), state);
        assert_eq!(claim.evidence(), Some(&evidence()));
    }
}

#[test]
fn other_states_allow_absent_evidence_without_becoming_verified() {
    for state in STATES {
        if matches!(state, ClaimState::Verified | ClaimState::Proven) {
            continue;
        }
        let claim = Claim::new(state, scope(), None).unwrap();
        assert_eq!(claim.state(), state);
        assert!(claim.evidence().is_none());
    }
}

#[test]
fn attaching_evidence_does_not_promote_negative_or_incomplete_states() {
    for state in [
        ClaimState::Unknown,
        ClaimState::Unsupported,
        ClaimState::Failed,
        ClaimState::Degraded,
    ] {
        let claim = Claim::new(state, scope(), Some(evidence())).unwrap();
        assert_eq!(claim.state(), state);
        assert_eq!(claim.evidence(), Some(&evidence()));
    }
}

#[test]
fn scope_and_provenance_are_retained_exactly() {
    let scope = ClaimScope::new(
        "Model-A",
        "Property β",
        "Tool v1; bound=32; assumption=trusted host",
    )
    .unwrap();
    let evidence = Evidence::new(
        "Reviewer-A v2",
        "reports/Run-A.json#Property%20B",
        timestamp(),
    )
    .unwrap();
    let claim = Claim::new(ClaimState::Proven, scope.clone(), Some(evidence.clone())).unwrap();
    assert_eq!(claim.scope(), &scope);
    assert_eq!(scope.subject(), "Model-A");
    assert_eq!(scope.property(), "Property β");
    assert_eq!(
        scope.conditions(),
        "Tool v1; bound=32; assumption=trusted host"
    );
    assert_eq!(evidence.producer(), "Reviewer-A v2");
    assert_eq!(evidence.reference(), "reports/Run-A.json#Property%20B");
    assert_eq!(evidence.recorded_at(), timestamp());
}

#[test]
fn every_scope_and_evidence_field_rejects_invalid_metadata() {
    let long = "x".repeat(4097);
    for input in [
        "",
        " ",
        "\t",
        " leading",
        "trailing ",
        "line\nbreak",
        "carriage\rreturn",
        "nul\0byte",
        "escape\u{1b}[31m",
        "delete\u{7f}",
        "control\u{85}",
        "\u{a0}edge",
        long.as_str(),
    ] {
        for (field, result) in [
            (
                "scope.subject",
                ClaimScope::new(input, "property", "conditions").map(|_| ()),
            ),
            (
                "scope.property",
                ClaimScope::new("subject", input, "conditions").map(|_| ()),
            ),
            (
                "scope.conditions",
                ClaimScope::new("subject", "property", input).map(|_| ()),
            ),
            (
                "evidence.producer",
                Evidence::new(input, "reference", timestamp()).map(|_| ()),
            ),
            (
                "evidence.reference",
                Evidence::new("producer", input, timestamp()).map(|_| ()),
            ),
        ] {
            assert_eq!(
                result,
                Err(ValidationError::InvalidMetadata { field }),
                "accepted invalid {field}: {input:?}"
            );
        }
    }
}

#[test]
fn metadata_bounds_are_bytes_and_accept_exact_limit() {
    for value in ["x".repeat(4096), "é".repeat(2048)] {
        let scope = ClaimScope::new(&value, &value, &value).unwrap();
        let evidence = Evidence::new(&value, &value, timestamp()).unwrap();
        assert_eq!(scope.conditions(), value);
        assert_eq!(evidence.reference(), value);
    }
    assert!(ClaimScope::new("é".repeat(2049), "property", "conditions").is_err());
    assert!(Evidence::new("producer", "é".repeat(2049), timestamp()).is_err());
}

#[test]
fn equality_preserves_every_scope_field() {
    let baseline = ClaimScope::new("subject", "property", "conditions").unwrap();
    let variants = [
        ClaimScope::new("Subject", "property", "conditions").unwrap(),
        ClaimScope::new("subject", "Property", "conditions").unwrap(),
        ClaimScope::new("subject", "property", "Conditions").unwrap(),
    ];
    let claim = Claim::new(ClaimState::Verified, baseline, Some(evidence())).unwrap();
    let mut set = HashSet::from([claim.clone()]);
    for scope in variants {
        let other = Claim::new(ClaimState::Verified, scope, Some(evidence())).unwrap();
        assert_ne!(claim, other);
        set.insert(other);
    }
    assert_eq!(set.len(), 4);
}

#[test]
fn equality_preserves_producer_reference_timestamp_and_absence() {
    let baseline = Evidence::new("producer", "reference", timestamp()).unwrap();
    let variants = [
        Evidence::new("Producer", "reference", timestamp()).unwrap(),
        Evidence::new("producer", "Reference", timestamp()).unwrap(),
        Evidence::new(
            "producer",
            "reference",
            timestamp() + Duration::from_secs(1),
        )
        .unwrap(),
    ];
    let claim = Claim::new(ClaimState::Observed, scope(), Some(baseline)).unwrap();
    let mut set = HashSet::from([claim.clone()]);
    for evidence in variants {
        let other = Claim::new(ClaimState::Observed, scope(), Some(evidence)).unwrap();
        assert_ne!(claim, other);
        set.insert(other);
    }
    set.insert(Claim::new(ClaimState::Observed, scope(), None).unwrap());
    assert_eq!(set.len(), 5);
}

#[test]
fn reports_can_retain_different_states_for_the_same_subject() {
    let claims = [
        Claim::new(ClaimState::Declared, scope(), None).unwrap(),
        Claim::new(ClaimState::Verified, scope(), Some(evidence())).unwrap(),
        Claim::new(ClaimState::Failed, scope(), Some(evidence())).unwrap(),
    ];
    assert_eq!(claims[0].scope(), claims[1].scope());
    assert_eq!(claims[1].scope(), claims[2].scope());
    assert_eq!(claims[0].state(), ClaimState::Declared);
    assert_eq!(claims[1].state(), ClaimState::Verified);
    assert_eq!(claims[2].state(), ClaimState::Failed);
}

#[test]
fn metadata_validation_errors_do_not_echo_inputs() {
    let secret = "secret-value\n";
    let error = Evidence::new("producer", secret, timestamp()).unwrap_err();
    assert!(!error.to_string().contains("secret-value"));
    assert!(!format!("{error:?}").contains("secret-value"));
    assert!(error.to_string().contains("evidence.reference"));
}
