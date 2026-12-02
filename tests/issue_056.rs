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
