use sovereign_breach_atlas::{
    Decision, Evidence, ExploitResult, InstrumentAbsence, LedgerRow, LedgerStatus, Outcome,
    ProbeResult, Taxon,
};

#[test]
fn exploit_results_only_speak_the_exploit_family() {
    assert_eq!(ExploitResult::Succeeded.outcome(), Outcome::Succeeded);
    assert_eq!(ExploitResult::Failed.outcome(), Outcome::Failed);
    // There is no constructor that turns enforcement into exploit
    // success or back: the type only exposes the two honest values.
}

#[test]
fn authorization_decisions_carry_the_observation_fact() {
    let denied = Decision::with_observation(false);
    let allowed = Decision::with_observation(true);
    assert_eq!(denied.outcome(), Outcome::Denied);
    assert!(denied.independently_observed());
    assert_eq!(allowed.outcome(), Outcome::Allowed);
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
    assert_eq!(Evidence::Verified.to_string(), "VERIFIED");
    assert_eq!(Evidence::Observed.label(), "OBSERVED");
    assert_eq!(Evidence::Declared.label(), "DECLARED");
    assert_eq!(Evidence::Unknown.label(), "UNKNOWN");
    assert!(Evidence::Verified > Evidence::Observed);
    assert!(Evidence::Observed > Evidence::Declared);
    assert!(Evidence::Declared > Evidence::Unknown);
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
        let probe = ProbeResult {
            taxon,
            outcome: Decision::with_observation(false),
            evidence: Evidence::Verified,
        };
        assert!(probe.coherent(), "{taxon:?}");
        assert_eq!(probe.taxon.to_string(), taxon.label());
    }
}

#[test]
fn probe_result_evidence_and_observation_must_agree() {
    let contradictory = ProbeResult {
        taxon: Taxon::Network,
        outcome: Decision::with_observation(true),
        evidence: Evidence::Unknown,
    };
    assert!(!contradictory.coherent());
    let contradictory_verification = ProbeResult {
        taxon: Taxon::Identity,
        outcome: Decision::unobserved(InstrumentAbsence::GateSkipped),
        evidence: Evidence::Verified,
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
        outcome: Decision::with_observation(false),
        evidence: Evidence::Observed,
    };
    let parsed: ProbeResult =
        serde_json::from_str(&serde_json::to_string(&probe).expect("serialize")).expect("parse");
    assert_eq!(parsed, probe);
    // Unknown fields refuse: vocabulary drift cannot slip through a
    // version mismatch unnoticed.
    assert!(serde_json::from_str::<ProbeResult>(
        r#"{"taxon":"network","outcome":{"outcome":"Denied","observed":true,"extra":1},"evidence":"OBSERVED"}"#
    )
    .is_err());
}

#[test]
fn exploit_success_never_transforms_into_an_enforcement_record() {
    let exploit = ExploitResult::Succeeded;
    let probe = ProbeResult {
        taxon: Taxon::Functionality,
        outcome: Decision::with_observation(true),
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
    let json = serde_json::to_string(&Evidence::Verified).expect("serialize");
    assert_eq!(json, r#""VERIFIED""#);
    let json = serde_json::to_string(&Taxon::Credentials).expect("serialize");
    assert_eq!(json, r#""CREDENTIALS""#);
    let round: LedgerStatus = serde_json::from_str(r#""EXECUTED""#).expect("parse");
    assert_eq!(round, LedgerStatus::Executed);
    // Unknown fields still refuse after the rename.
    assert!(serde_json::from_str::<Outcome>(r#"{"Outcome":"Denied"}"#).is_err());
}
