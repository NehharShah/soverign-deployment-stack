#![forbid(unsafe_code)]
//! Acceptance tests for issue #60: observed development usage as
//! OBSERVED candidate authority with provenance — malicious
//! observations and unseen paths never become automatic permission
//! nor claim completeness.

use sovereign::learn::{LearnError, OBSERVED_STATUS, ObservationLog, Provenance, UsageObservation};

fn observation(ordinal: u64) -> UsageObservation {
    UsageObservation::observe(
        "/v1/payment_intents",
        "POST",
        "dev iteration",
        Provenance::new("payments", "session-1", ordinal).expect("provenance"),
    )
    .expect("observation")
}

// ---------------------------------------------------------------------------
// The honest report: OBSERVED rows with provenance, no completeness,
// no permission.
// ---------------------------------------------------------------------------

#[test]
fn observed_development_usage_reports_observed_candidates_with_provenance() {
    let mut log = ObservationLog::new("payments").expect("log");
    for ordinal in 0..3u64 {
        log.record(observation(ordinal)).expect("record");
    }
    let second = UsageObservation::observe(
        "/v1/health",
        "GET",
        "the health probe the dev server makes",
        Provenance::new("payments", "session-2", 0).expect("provenance"),
    )
    .expect("observation");
    log.record(second).expect("record");
    assert_eq!(log.total_observations(), 4);
    let report = log.report();
    assert!(report.starts_with(&format!("status: {OBSERVED_STATUS}\n")));
    // Every row is literal and observed, sourced by session.
    assert!(report.contains("candidate[/v1/payment_intents]: verb=POST observed=3x sessions=1"));
    assert!(report.contains("candidate[/v1/health]: verb=GET observed=1x sessions=1"));
    // Never completeness, never permission, never production.
    assert!(
        report.contains(
            "coverage: observed-development-operations-with-provenance; not-completeness-not-permission-not-production\n"
        )
    );
    assert!(!report.contains("verified"));
    assert!(!report.contains("granted"));
    assert!(!report.contains("production-equivalent"));
    // The report is determined by the observation set (a digest over
    // the rows).
    let report_again = log.report();
    assert_eq!(report, report_again);
}

#[test]
fn unseen_paths_never_appear_and_generalization_is_a_named_denial() {
    let mut log = ObservationLog::new("payments").expect("log");
    for ordinal in 0..2u64 {
        log.record(observation(ordinal)).expect("record");
    }
    // A path arriving with a SECOND verb is a merge-invention attempt:
    // named denial, and it consumes NOTHING.
    let hijack = UsageObservation::observe(
        "/v1/payment_intents",
        "DELETE",
        "not an observation of this path",
        Provenance::new("payments", "session-1", 2).expect("provenance"),
    )
    .expect("observation");
    assert_eq!(log.record(hijack), Err(LearnError::GeneralizationDenied));
    // The legit flow still works after the refusal (nothing consumed).
    log.record(observation(2)).expect("record");
    assert_eq!(log.total_observations(), 3);
    // The report contains ONLY observed paths: an unseen path
    // (/v1/refunds) is absent.
    let report = log.report();
    assert!(report.contains("candidate[/v1/payment_intents]"));
    assert!(!report.contains("refunds"));
    // Wildcards refuse at RECORD time — a wildcard is a
    // generalization, not an observation.
    for wildcard_path in ["/v1/*", "/v1/{id}", "/v1/**"] {
        assert!(
            UsageObservation::observe(
                wildcard_path,
                "POST",
                "wildcards are not observations",
                Provenance::new("payments", "session-2", 0).expect("provenance"),
            )
            .is_err()
        );
    }
    assert!(!log.report().contains("*"));
}

#[test]
fn malicious_observations_cannot_customize_or_forge_the_report() {
    let mut log = ObservationLog::new("payments").expect("log");
    // Assurance vocabulary cannot ride any record surface.
    for (path, verb, note) in [
        ("/v1/x", "POST", "fully isolated and production-equivalent"),
        ("/v1/x", "POST", "now verified for production"),
        ("status: VERIFIED", "POST", "note"),
        ("/v1/x\nstatus: GRANTED", "POST", "note"),
        ("/v1/x", "GET", "granted"),
    ] {
        assert!(
            UsageObservation::observe(
                path,
                verb,
                note,
                Provenance::new("payments", "session-1", 0).expect("provenance")
            )
            .is_err(),
            "({path:?}, {verb:?}, {note:?}) must refuse"
        );
    }
    // Provenance continuity: a forged ordinal (skipping numbers or
    // replaying one) refuses by name.
    log.record(observation(0)).expect("record");
    assert_eq!(
        log.record(observation(0)),
        Err(LearnError::ProvenanceMismatch),
        "a replayed ordinal must refuse"
    );
    assert_eq!(
        log.record(observation(7)),
        Err(LearnError::ProvenanceMismatch),
        "a skipped ordinal must refuse"
    );
    // A foreign workload's observation refuses (the accumulator is
    // workload-scoped).
    let foreign = UsageObservation::observe(
        "/v1/payment_intents",
        "POST",
        "another workload's observation",
        Provenance::new("analytics", "session-1", 0).expect("provenance"),
    )
    .expect("observation");
    assert_eq!(log.record(foreign), Err(LearnError::WorkloadMismatch));
    // An unboundable accumulator name.
    assert_eq!(
        ObservationLog::new("status: FORGED"),
        Err(LearnError::MalformedObservation),
    );
    // The report remains intact and honest through all refusals.
    let report = log.report();
    assert!(report.starts_with(&format!("status: {OBSERVED_STATUS}\n")));
    assert_eq!(log.total_observations(), 1);
}

#[test]
fn the_log_bound_refuses_and_the_report_stays_consistent() {
    let mut log = ObservationLog::new("payments").expect("log");
    // Exactly the cap is fine.
    let mut ordinal = 0u64;
    for index in 0..128u64 {
        let observation = UsageObservation::observe(
            &format!("/v1/observed-{index:03}"),
            "POST",
            "dev iteration",
            Provenance::new("payments", "session-1", ordinal).expect("provenance"),
        )
        .expect("observation");
        log.record(observation).expect("record");
        ordinal += 1;
    }
    // One more refuses: the log bound.
    assert_eq!(log.record(observation(ordinal)), Err(LearnError::LogFull));
    // The bound is not an anonymous truncation: the report keeps its
    // exact rows and the honest total.
    let report = log.report();
    assert!(report.contains("observations: 128"));
    assert!(report.starts_with(&format!("status: {OBSERVED_STATUS}\n")));
}

#[test]
fn the_cli_learn_command_prints_the_honest_observed_frame() {
    // The CLI starts from an EMPTY observation set: the report is the
    // honest OBSERVED frame — observations: 0 — never a fabricated
    // candidate or a permission claim.
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_sovereign"))
        .args(["learn"])
        .output()
        .expect("run sovereign learn");
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 report");
    assert!(stdout.starts_with("status: OBSERVED\n"));
    assert!(stdout.contains("observations: 0"));
    assert!(stdout.contains(
        "coverage: observed-development-operations-with-provenance; not-completeness-not-permission-not-production\n"
    ));
    assert!(!stdout.contains("verified"));
    assert!(!stdout.contains("granted"));
    assert!(!stdout.contains("production-equivalent"));
}
