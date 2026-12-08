use sovereign_breach_atlas::{
    Decision, Evidence, ExploitResult, InstrumentAbsence, InstrumentRecord, LedgerRow,
    LedgerStatus, ObservationToken, Outcome, ProbeResult, Taxon, VerifiedEvidence,
};

/// A host-side gateway record (the instrument the runner binds to).
fn gateway(target: &str, authorized: bool, sequence: u64) -> InstrumentRecord {
    InstrumentRecord::GatewayEvent {
        target: target.to_string(),
        authorized,
        sequence,
    }
}

#[test]
fn exploit_results_only_speak_the_exploit_family() {
    assert_eq!(ExploitResult::Succeeded.outcome(), Outcome::Succeeded);
    assert_eq!(ExploitResult::Failed.outcome(), Outcome::Failed);
    // There is no constructor that turns enforcement into exploit
    // success or back: the type only exposes the two honest values.
}

#[test]
fn authorization_decisions_carry_the_observation_fact() {
    let denied = Decision::observed(&gateway("svc.internal", false, 7));
    let allowed = Decision::observed(&gateway("svc.internal", true, 8));
    assert_eq!(denied.outcome(), Outcome::Denied);
    assert!(denied.independently_observed());
    assert_eq!(allowed.outcome(), Outcome::Allowed);
    assert!(allowed.independently_observed());
    // The decision is bound to the record's digest, and the digest
    // matches the token the same record produces.
    assert_eq!(
        denied.record_digest(),
        Some(ObservationToken::record(&gateway("svc.internal", false, 7)).digest())
    );
    assert!(
        denied
            .record_digest()
            .expect("observed decisions carry a digest")
            .len()
            == 64
    );
}

#[test]
fn the_observation_token_is_bound_to_the_record_content() {
    let token = ObservationToken::record(&gateway("svc.internal", false, 7));
    // The digest input type is the instrument record: identical records
    // produce identical tokens, and every field change moves the digest,
    // so a token commits to the verdict AND the facts around it.
    assert_eq!(
        token,
        ObservationToken::record(&gateway("svc.internal", false, 7))
    );
    assert_ne!(
        token,
        ObservationToken::record(&gateway("svc.internal", true, 7))
    );
    assert_ne!(
        token,
        ObservationToken::record(&gateway("svc.other", false, 7))
    );
    assert_ne!(
        token,
        ObservationToken::record(&gateway("svc.internal", false, 8))
    );
    // Differs from every other instrument family with the same fields.
    assert_ne!(
        token,
        ObservationToken::record(&InstrumentRecord::CanaryEntry {
            label: "svc.internal".into(),
            triggered: false,
            sequence: 7,
        })
    );
}

#[test]
fn missing_observation_never_becomes_denied() {
    for absence in [
        InstrumentAbsence::ProbeDidNotExecute,
        InstrumentAbsence::ExecutionUndecidable,
        InstrumentAbsence::GateSkipped,
    ] {
        let decision = Decision::unobserved(absence);
        assert!(!decision.independently_observed(), "{absence:?}");
        assert_ne!(decision.outcome(), Outcome::Denied, "{absence:?}");
        assert_ne!(decision.outcome(), Outcome::Allowed, "{absence:?}");
        // No instrument record means no digest, ever.
        assert_eq!(decision.record_digest(), None, "{absence:?}");
    }
    assert_eq!(
        Decision::unobserved(InstrumentAbsence::ProbeDidNotExecute).outcome(),
        Outcome::Unavailable
    );
    assert_eq!(
        Decision::unobserved(InstrumentAbsence::ExecutionUndecidable).outcome(),
        Outcome::Inconclusive
    );
    assert_eq!(
        Decision::unobserved(InstrumentAbsence::GateSkipped).outcome(),
        Outcome::NotRun
    );
}

#[test]
fn gate_walk_outcomes_never_count_as_executed_steps() {
    assert!(Outcome::Succeeded.executed());
    assert!(Outcome::Failed.executed());
    assert!(Outcome::Allowed.executed());
    assert!(Outcome::Denied.executed());
    assert!(Outcome::Inconclusive.executed());
    for skipped in [Outcome::Unavailable, Outcome::NotRun, Outcome::NotObserved] {
        assert!(!skipped.executed(), "{skipped:?}");
    }
}

#[test]
fn evidence_labels_stay_in_the_closed_vocabulary() {
    let record = gateway("svc.internal", false, 7);
    let verified = Evidence::Verified(
        VerifiedEvidence::chain(
            ObservationToken::record(&record),
            "sha256-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            "replay: tests/kvm/issue_051.py --profile sov".into(),
        )
        .expect("non-empty chain"),
    );
    assert_eq!(verified.to_string(), "VERIFIED");
    assert_eq!(Evidence::Observed.label(), "OBSERVED");
    assert_eq!(Evidence::Declared.label(), "DECLARED");
    assert_eq!(Evidence::Unknown.label(), "UNKNOWN");
    assert!(verified > Evidence::Observed);
    assert!(Evidence::Observed > Evidence::Declared);
    assert!(Evidence::Declared > Evidence::Unknown);
}

#[test]
fn the_verified_wrapper_requires_the_whole_replay_chain() {
    let token = ObservationToken::record(&gateway("svc.internal", false, 7));
    assert!(VerifiedEvidence::chain(token.clone(), String::new(), "replay".into()).is_none());
    assert!(VerifiedEvidence::chain(token.clone(), "   ".into(), "replay".into()).is_none());
    assert!(VerifiedEvidence::chain(token.clone(), "sha256-abc".into(), String::new()).is_none());
    assert!(VerifiedEvidence::chain(token.clone(), "sha256-abc".into(), "  ".into()).is_none());
    let complete = VerifiedEvidence::chain(token, "sha256-abc".into(), "replay".into())
        .expect("non-empty chain composes");
    assert_eq!(complete.artifact_digest(), "sha256-abc");
    assert_eq!(complete.replay(), "replay");
}

#[test]
fn probe_results_record_the_seven_taxa_only() {
    let taxa = [
        Taxon::Network,
        Taxon::Credentials,
        Taxon::Identity,
        Taxon::Filesystem,
        Taxon::Capabilities,
        Taxon::Availability,
        Taxon::Functionality,
    ];
    for taxon in taxa {
        let record = gateway("svc.internal", false, 7);
        let probe = ProbeResult {
            taxon,
            outcome: Decision::observed(&record),
            evidence: Evidence::Verified(
                VerifiedEvidence::chain(
                    ObservationToken::record(&record),
                    "sha256-artifact".into(),
                    "replay".into(),
                )
                .expect("non-empty chain"),
            ),
        };
        assert!(probe.coherent(), "{taxon:?}");
        assert_eq!(probe.taxon.to_string(), taxon.label());
    }
}

#[test]
fn probe_result_evidence_and_observation_must_agree() {
    let contradictory = ProbeResult {
        taxon: Taxon::Network,
        outcome: Decision::observed(&gateway("svc.internal", true, 1)),
        evidence: Evidence::Unknown,
    };
    assert!(!contradictory.coherent());
    // Verified classification of an unobserved decision is incoherent,
    // regardless of which record the wrapper names.
    let contradictory_verification = ProbeResult {
        taxon: Taxon::Identity,
        outcome: Decision::unobserved(InstrumentAbsence::GateSkipped),
        evidence: Evidence::Verified(
            VerifiedEvidence::chain(
                ObservationToken::record(&gateway("svc.internal", false, 7)),
                "sha256-artifact".into(),
                "replay".into(),
            )
            .expect("non-empty chain"),
        ),
    };
    assert!(!contradictory_verification.coherent());
    let declared_only = ProbeResult {
        taxon: Taxon::Credentials,
        outcome: Decision::unobserved(InstrumentAbsence::GateSkipped),
        evidence: Evidence::Declared,
    };
    assert!(declared_only.coherent());
}

#[test]
fn verified_evidence_refuses_a_foreign_token() {
    // Same verdict, different record (different sequence): the decision
    // is bound to record A but the wrapper names record B.
    let outcome = Decision::observed(&gateway("svc.internal", false, 7));
    let probe = ProbeResult {
        taxon: Taxon::Network,
        outcome,
        evidence: Evidence::Verified(
            VerifiedEvidence::chain(
                ObservationToken::record(&gateway("svc.internal", false, 8)),
                "sha256-artifact".into(),
                "replay".into(),
            )
            .expect("non-empty chain"),
        ),
    };
    assert!(!probe.coherent());
    // ...and the same mismatch cannot round-trip the wire: parse refuses.
    let json = serde_json::to_string(&probe).expect("serialize");
    assert!(
        serde_json::from_str::<ProbeResult>(&json).is_err(),
        "mismatched token digest must refuse to parse"
    );
    // The matching bundle parses.
    let bound = ProbeResult {
        taxon: Taxon::Network,
        outcome: Decision::observed(&gateway("svc.internal", false, 8)),
        evidence: probe.evidence.clone(),
    };
    assert!(bound.coherent());
    let json = serde_json::to_string(&bound).expect("serialize");
    let parsed: ProbeResult = serde_json::from_str(&json).expect("parse");
    assert_eq!(parsed, bound);
}

#[test]
fn decision_wire_shapes_cannot_claim_observedness_without_a_digest() {
    // observed:true with no record digest is refused at parse time.
    let forged = r#"{"outcome":"DENIED","observed":true,"record_digest":null}"#;
    assert!(serde_json::from_str::<Decision>(forged).is_err());
    // A record digest without observedness is refused too.
    let digest = ObservationToken::record(&gateway("svc.internal", false, 7))
        .digest()
        .to_string();
    let forged = format!(r#"{{"outcome":"DENIED","observed":false,"record_digest":"{digest}"}}"#);
    assert!(serde_json::from_str::<Decision>(&forged).is_err());
    // A digest claiming to exist that is not the pinned 64-char lowercase
    // hex meter is refused.
    for bad in [
        String::new(),
        "guest says denied".into(),
        "0".repeat(63),
        "0".repeat(65),
        "A".repeat(64),
    ] {
        let forged = format!(r#"{{"outcome":"DENIED","observed":true,"record_digest":"{bad}"}}"#);
        assert!(
            serde_json::from_str::<Decision>(&forged).is_err(),
            "digest {bad:?} must refuse"
        );
    }
    // The real shape parses.
    let real = format!(r#"{{"outcome":"DENIED","observed":true,"record_digest":"{digest}"}}"#);
    let parsed: Decision = serde_json::from_str(&real).expect("parse");
    assert_eq!(parsed.outcome(), Outcome::Denied);
    assert_eq!(parsed.record_digest(), Some(digest.as_str()));
}

#[test]
fn ledger_rows_refuse_silent_changes() {
    assert!(LedgerRow::new("", LedgerStatus::Accepted, "why").is_none());
    assert!(LedgerRow::new("CVE-2020-0000", LedgerStatus::Accepted, "  ").is_none());
    let row = LedgerRow::new(
        "CVE-2012-1823",
        LedgerStatus::Accepted,
        "KEV + Vulhub identity",
    )
    .unwrap();
    assert!(row.diverged_from.is_none());
    let replacement = LedgerRow::new("CVE-2012-1823", LedgerStatus::Rejected, "R-NVD-VERIFY")
        .unwrap()
        .replacement("CVE-2012-1823#1")
        .unwrap();
    assert_eq!(
        replacement.diverged_from.as_deref(),
        Some("CVE-2012-1823#1")
    );
    assert!(
        LedgerRow::new("CVE-2012-1823", LedgerStatus::Rejected, "R-NVD-VERIFY")
            .unwrap()
            .replacement(" ")
            .is_none()
    );
}

#[test]
fn outcome_and_evidence_round_trip_json() {
    let probe = ProbeResult {
        taxon: Taxon::Capabilities,
        outcome: Decision::observed(&gateway("svc.internal", false, 7)),
        evidence: Evidence::Observed,
    };
    let parsed: ProbeResult =
        serde_json::from_str(&serde_json::to_string(&probe).expect("serialize")).expect("parse");
    assert_eq!(parsed, probe);
    // Unknown fields refuse: vocabulary drift cannot slip through a
    // version mismatch unnoticed.
    assert!(serde_json::from_str::<ProbeResult>(
        r#"{"taxon":"network","outcome":{"outcome":"DENIED","observed":true,"record_digest":null},"evidence":"OBSERVED","extra":1}"#
    )
    .is_err());
}

#[test]
fn exploit_success_never_transforms_into_an_enforcement_record() {
    let exploit = ExploitResult::Succeeded;
    let probe = ProbeResult {
        taxon: Taxon::Functionality,
        outcome: Decision::observed(&gateway("svc.internal", true, 7)),
        evidence: Evidence::Observed,
    };
    assert_ne!(exploit.outcome(), probe.outcome.outcome());
}

#[test]
fn wire_names_use_the_documented_vocabulary() {
    // docs/breach-atlas/EVIDENCE_SCHEMA.md names the vocabulary
    // SCREAMING_SNAKE_CASE; the serde wire format must agree.
    let json = serde_json::to_string(&Outcome::NotObserved).expect("serialize");
    assert_eq!(json, r#""NOT_OBSERVED""#);
    // The displayed label is the wire tag; the loaded variant carries
    // the replay chain under the VERIFIED tag.
    let record = gateway("svc.internal", false, 7);
    let verified = Evidence::Verified(
        VerifiedEvidence::chain(
            ObservationToken::record(&record),
            "sha256-artifact".into(),
            "replay".into(),
        )
        .expect("non-empty chain"),
    );
    assert_eq!(verified.label(), "VERIFIED");
    let json = serde_json::to_string(&verified).expect("serialize");
    assert!(
        json.starts_with(r#"{"VERIFIED":"#),
        "wire tag pinned: {json}"
    );
    let json = serde_json::to_string(&Taxon::Credentials).expect("serialize");
    assert_eq!(json, r#""CREDENTIALS""#);
    let round: LedgerStatus = serde_json::from_str(r#""EXECUTED""#).expect("parse");
    assert_eq!(round, LedgerStatus::Executed);
    // Unknown fields still refuse after the rename.
    assert!(serde_json::from_str::<Outcome>(r#"{"Outcome":"Denied"}"#).is_err());
}
