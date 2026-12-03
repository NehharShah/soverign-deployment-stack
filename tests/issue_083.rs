#![forbid(unsafe_code)]
//! Acceptance pins for issue #84 / work item 083: the reproducible
//! security/performance benchmark harness. The harness itself is
//! `scripts/benchmark_083.py` (host-independent self-check + the
//! hardware-gated full measurement); these Rust pins lock the DISCIPLINE
//! and the wiring: the anti-gating rules must be enforced by the code (a
//! disabled-enforcement row can never be reported, excluded failures are
//! forbidden, a missing metric row makes the report INCOMPLETE), the
//! identical-authority corpus must gate both sides, the hardware leg
//! must FAIL without the named prerequisites (never a skip), and the
//! documentation's claims must be honest about what is measured.

use std::{fs, path::Path};

fn read(path: &str) -> String {
    fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(path))
        .expect("the benchmark harness exists")
}

#[test]
fn the_anti_gaming_rules_are_enforced_in_the_harness_code() {
    let harness = read("scripts/benchmark_083.py");
    // Enforcement must be declared-enabled to report anything.
    assert!(harness.contains("enforcement disabled can never be reported"));
    // Excluded failures are forbidden (the counted tall must cover the
    // observed failures).
    assert!(harness.contains("excluded failures are forbidden"));
    // More counted failures than issued requests is impossible.
    assert!(harness.contains("more counted failures than issued requests"));
    // The empty sample list is a failure, not a zero.
    assert!(harness.contains("the latency sample list is empty"));
    // The review's kernel exploits are canaried (NaN, unsorted, bools,
    // truthy-string flags).
    assert!(harness.contains("not sorted"));
    assert!(harness.contains("a non-finite latency sample"));
    assert!(harness.contains("meaningless failure count"));
    // A row with failures it did not count is refused.
    // The anchor lives in the enforcing tally (not only in a test regex).
    assert!(harness.contains("failed requests it did not count"));
}

#[test]
fn the_identical_authority_corpus_gates_both_sides() {
    let harness = read("scripts/benchmark_083.py");
    // The 15-row ADR-0006-style corpus, and the divergence finder.
    assert!(harness.contains("DECISION_CORPUS"));
    for request in [
        "valid-small",
        "over-max-request",
        "unknown-extra-attribute",
        "wildcard-resource",
    ] {
        assert!(
            harness.contains(request),
            "the corpus row {request} is pinned"
        );
    }
    assert!(harness.contains("did not decide"));
    assert!(harness.contains("the sides disagree"));
}

#[test]
fn the_hardware_leg_fails_without_prerequisites_never_skips() {
    let harness = read("scripts/benchmark_083.py");
    assert!(harness.contains("BENCHMARK LEG FAILED (never skipped)"));
    assert!(harness.contains("SOVEREIGN_KVM_TEST_HOST"));
    assert!(harness.contains("/dev/kvm"));
    assert!(harness.contains("PREREQUISITES-FAILED"));
}

#[test]
fn the_wiring_and_documentation_are_honest() {
    // `just benchmark` runs the real harness (not unavailable.sh).
    let justfile = read("justfile");
    assert!(
        justfile.contains("python3 scripts/benchmark_083.py"),
        "the benchmark recipe must invoke the harness"
    );
    assert!(
        !justfile.contains("unavailable.sh 'runtime benchmarks' 083"),
        "the unimplemented-stub recipe must be gone"
    );
    // The metric catalog matches the issue's measurements.
    let harness = read("scripts/benchmark_083.py");
    for metric in [
        "startup_ready_seconds",
        "resident_memory_kb",
        "latency_p95_ms",
        "throughput_rps",
        "image_size_mb",
    ] {
        assert!(
            harness.contains(metric),
            "the metric {metric} is in the catalog"
        );
    }
    // The evidence classifies its instrumentation honestly: the
    // hardware numbers are NOT claimed anywhere in this workspace.
    let evidence = read("docs/evidence/083.md");
    // No fabricated measurement row in ANY plausible spelling.
    for fabrication in [
        "startup_ready_seconds: ",
        "startup_ready_seconds =",
        "resident_memory_kb:",
        "latency_p50_ms =",
    ] {
        assert!(
            !evidence.contains(fabrication),
            "a fabricated measurement {fabrication:?} appeared"
        );
    }
    assert!(evidence.contains("UNKNOWN"));
    assert!(evidence.contains("PREREQUISITES-FAILED"));
}
