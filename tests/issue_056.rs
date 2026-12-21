#![forbid(unsafe_code)]
//! Acceptance tests for issue #56: the explicit local isolation
//! downgrade — policy development without KVM with the concrete
//! isolation differences displayed, and no path that labels a local
//! sandbox equivalent to production or rescues a production failure.

use sovereign::devprofile::{
    DEGRADED_STATUS, DevError, DevRequest, ISOLATION_DIFFERENCES, LocalDevIsolation,
};

#[test]
fn dev_adapter_runs_without_kvm_and_displays_concrete_differences() {
    let profile = LocalDevIsolation::activate(
        DevRequest::explicit(),
        false,
        vec![(
            "policy-iteration".to_owned(),
            "manifest v2 compiled against the dev claim surface".to_owned(),
        )],
    )
    .expect("explicit activation");
    // Status: the constant DEGRADED — first and always; the record
    // never claims production equivalence in any wording.
    assert_eq!(profile.status(), "DEGRADED");
    assert_eq!(profile.status(), DEGRADED_STATUS);
    assert!(!profile.run_record().contains("production-equivalent"));
    // The differences are concrete, not a euphemism: five named
    // production columns with the dev-side cost stated in each.
    let record = profile.run_record();
    assert!(record.starts_with("status: DEGRADED\n"));
    assert!(record.contains("degraded; production equivalence not claimed"));
    assert!(!record.contains("production-equivalent"));
    for (name, detail) in ISOLATION_DIFFERENCES {
        assert!(
            record.contains(&format!("difference[{name}]")),
            "{name} missing"
        );
        assert!(
            detail.contains("production:"),
            "{name} lacks the production column"
        );
    }
    // The policy-iteration observation is carried as WORK, never as an
    // isolation claim.
    assert!(record.contains("observation[policy-iteration]: manifest v2 compiled"));
}

#[test]
fn no_fallback_from_production_failure_to_the_local_sandbox() {
    // The acceptance edge: production failed, someone reaches for the
    // dev adapter as a rescue — refused, always, from any state.
    let request = DevRequest::explicit();
    assert_eq!(
        LocalDevIsolation::activate(request.clone(), true, Vec::new()),
        Err(DevError::FallbackDenied)
    );
    // And the refusal is not a one-shot latch that later flips: retries
    // with the fallback flag deny identically.
    assert_eq!(
        LocalDevIsolation::activate(request, true, Vec::new()),
        Err(DevError::FallbackDenied)
    );
}

#[test]
fn request_must_be_explicit_and_records_stay_degraded() {
    // With observations absent, the record is still fully explicit
    // about the degradation (empty observations are honest, not a
    // downgrade of the status vocabulary).
    let profile = LocalDevIsolation::activate(DevRequest::explicit(), false, Vec::new())
        .expect("explicit activation with no observations");
    let record = profile.run_record();
    assert!(record.starts_with("status: DEGRADED\n"));
    assert!(record.contains("degraded; production equivalence not claimed"));
    assert!(!record.contains("production-equivalent"));
    // The equivalence vocabulary is structurally absent: no
    // production-equivalent/verified/secure claims can be sourced from
    // this module.
    for invented in [
        "production-equivalent",
        "equivalent to production",
        "fully isolated",
    ] {
        assert!(!record.contains(invented), "{invented} must not appear");
    }
}

#[test]
fn hostile_observations_cannot_forge_record_lines() {
    // The fresh-review HIGH-1 pin: observations are validated at
    // activation - a forged status line, a forged difference line, the
    // equivalence vocabulary, newlines, and control characters all
    // refuse; the record can only carry module-authored structure.
    let policy = DevRequest::explicit();
    let cases: Vec<(&str, Vec<(String, String)>)> = vec![
        (
            "forged-status-line",
            vec![("summary".to_owned(), "x\nstatus: VERIFIED".to_owned())],
        ),
        (
            "forged-difference-line",
            vec![("summary".to_owned(), "xdifference[lies]: none".to_owned())],
        ),
        (
            "forged-observation-line",
            vec![("summary".to_owned(), "x\nobservation[lies]: 1".to_owned())],
        ),
        (
            "equivalence-vocabulary",
            vec![(
                "summary".to_owned(),
                "fully isolated and production-equivalent".to_owned(),
            )],
        ),
        (
            "newline-injection",
            vec![("newline".to_owned(), "line1\nline2".to_owned())],
        ),
        (
            "control-character",
            vec![("control".to_owned(), "x\u{7f}".to_owned())],
        ),
        ("empty-name", vec![(String::new(), "x".to_owned())]),
        ("overlong-value", vec![("big".to_owned(), "x".repeat(257))]),
    ];
    for (label, observations) in cases {
        assert!(
            LocalDevIsolation::activate(policy.clone(), false, observations).is_err(),
            "observation channel ({label}) must refuse the forged record line"
        );
    }
    // Over the observation-count bound.
    let flood: Vec<(String, String)> = (0..17)
        .map(|index| (format!("obs-{index:03}"), "value".to_owned()))
        .collect();
    assert!(
        LocalDevIsolation::activate(policy, false, flood).is_err(),
        "observation count over the bound must refuse"
    );
}

#[test]
fn the_cli_dev_command_prints_the_degraded_record() {
    // The CLI dev command creates an explicit request only; there is no
    // production-failure flag reachable from the command line (the
    // no-fallback gate lives in the library).
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_sovereign"))
        .args(["dev"])
        .output()
        .expect("run sovereign dev");
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 record");
    assert!(stdout.starts_with("status: DEGRADED\n"));
    assert!(stdout.contains("difference[kernel-boundary]"));
    assert!(!stdout.contains("production-equivalent"));
}
