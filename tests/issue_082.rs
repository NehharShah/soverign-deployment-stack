#![forbid(unsafe_code)]
//! Acceptance pins for issue #83 / work item 082: the independent
//! adversarial release review. The review itself is recorded in
//! docs/release/adversarial-release-review.md (two independent fresh
//! reviewer contexts; findings carry severity/evidence/disposition);
//! these pins lock the REVIEW RECORD to the discipline — every finding
//! resolves to a valid disposition, no unresolved code-level HIGH or
//! CRITICAL stands, the correction targets really carry the fixed
//! semantics, and the record cannot be neutered (findings deleted,
//! verdicts rewritten, the closure gate emptied).

use std::fs;
use std::path::Path;

fn read(path: &str) -> String {
    fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(path))
        .expect("the review record exists")
}

/// A finding's recorded disposition state (the closed vocabulary of the
/// INV-014 classification the record must use).
fn disposition_state(line: &str) -> Option<&'static str> {
    for state in ["RESOLVED", "RECORDED", "DECLARED", "VERIFIED", "OBSERVED"] {
        if line.contains(&format!("**Disposition:** {state}")) {
            return Some(state);
        }
    }
    None
}

#[test]
fn every_reviewed_finding_carries_severity_and_disposition() {
    let review = read("docs/release/adversarial-release-review.md");
    // Every finding heading (### R...) is followed by an Evidence and a
    // Disposition fieldording in the same block.
    let findings: Vec<&str> = review
        .lines()
        .filter(|line| line.starts_with("### R"))
        .collect();
    assert!(
        findings.len() >= 12,
        "the review recorded the full merged finding set: {}",
        findings.len()
    );
    let mut scanned = 0usize;
    for finding in &findings {
        let start = review.find(finding).expect("finding position");
        let rest = &review[start..];
        let block_end = rest.find("###").and_then(|rel| {
            let abs = start + rel;
            (abs > start + finding.len()).then_some(abs)
        });
        let block = rest
            .get(finding.len()..block_end.map(|abs| abs - start).unwrap_or(rest.len()))
            .unwrap_or(rest);
        assert!(
            block.contains("**Evidence:"),
            "{} lacks an evidence field",
            finding
                .trim_start_matches("### ")
                .split('—')
                .next()
                .unwrap_or("")
        );
        let disposition = block.lines().find_map(disposition_state);
        assert!(
            disposition.is_some(),
            "{} carries no valid disposition (RESOLVED/RECORDED/DECLARED/VERIFIED/OBSERVED)",
            finding
                .trim_start_matches("### ")
                .split('—')
                .next()
                .unwrap_or("")
        );
        scanned += 1;
    }
    assert_eq!(scanned, findings.len());
}

#[test]
fn no_unresolved_code_level_high_or_critical_remains() {
    let review = read("docs/release/adversarial-release-review.md");
    // The severity vocabulary is per-finding prefix (### Rn HIGH — …).
    for line in review.lines().filter(|l| l.starts_with("### R")) {
        let is_high = line.contains("HIGH");
        let is_critical = line.contains("CRITICAL");
        if is_high || is_critical {
            // A code-level HIGH/CRITICAL must carry the RESOLVED
            // disposition in its own block (a resolution claim outside
            // the finding is not a resolution); the single exception is
            // the RECORDED environment condition (R6), which the
            // closure gate names explicitly with its owner.
            let start = review.find(line).expect("finding position");
            let block = &review[start
                ..review[start + 1..]
                    .find("### R")
                    .map(|rel| start + 1 + rel)
                    .unwrap_or(review.len())];
            let resolved = block.contains("**Disposition:** RESOLVED");
            if line.contains("R6") {
                assert!(block.contains("**Disposition:** RECORDED"), "{line}");
            } else {
                assert!(
                    resolved,
                    "a HIGH/CRITICAL code-level finding must be RESOLVED before closure: {line}"
                );
            }
        }
    }
    // The record's closure gate states every code-level HIGH/CRITICAL
    // is resolved and names the recorded environment condition.
    assert!(review.contains("## Closure gate"));
    assert!(review.contains("R1-R5 and R7-R11 are RESOLVED"));
    assert!(review.contains("R6 is RECORDED"));
    assert!(review.contains("Actions billing"));
    assert!(review.contains("No unresolved code-level HIGH/CRITICAL remains"));
}

#[test]
fn the_review_targets_really_carry_the_fixed_semantics() {
    // R2/R3: the old vacuity surface is gone from 077/079.
    let test77 = read("tests/issue_077.rs");
    assert!(
        !test77.contains("|| Manifest::parse(&overflow).is_ok())"),
        "the tautology must be gone"
    );
    assert!(
        test77.contains("failure_ctx"),
        "reproducing input in the failure context"
    );
    let test79 = read("tests/issue_079.rs");
    assert!(
        test79.contains("CompiledPolicy::compile"),
        "the monotonicity property must drive the REAL compiled policy"
    );
    assert!(
        !test79.contains("let loose = value <= limit as i64;"),
        "the self-referential arithmetic must be gone"
    );
    // R4: the 081 canaries carry the demonstrated bypass shapes.
    let test81 = read("tests/issue_081.rs");
    assert!(test81.contains("[workspace.dependencies.evildep]"));
    assert!(test81.contains("[target.'cfg(unix)'.dependencies.evildep]"));
    assert!(test81.contains("[replace]"));
    assert!(test81.contains("SYMLINKED .cargo"));
    assert!(test81.contains("patch.crates-io"));
    // R5: the matrix + declaration corrections.
    let matrix = read("docs/security/attack-matrix.md");
    assert!(matrix.contains("| AT-008 | Semantic provider substitution | Keep policy text but retarget account, secret reference, entity context or adapter | Independent admission rejects changed semantic tuple | 006,011,012 | 024,058,084 |"));
    assert!(matrix.contains("| AT-019 | Provider lock-in/downgrade | Remove tailnet/SaaS; substitute local adapter for KVM | Supported alternative works; local mode explicitly DEGRADED | 012,014,015 | 056,069,075 |"));
    let test069 = read("tests/issue_069.rs");
    assert!(test069.contains("(INV-012: a network-only"));
    // R7/R8/R9: the aggregator hardening.
    let aggregator = read("tests/kvm/issue_084.py");
    assert!(aggregator.contains("Ran ("));
    assert!(aggregator.contains("RUN-IN-PROGRESS"));
    assert!(aggregator.contains("rglob(\"*.py\")"));
    // R10: the taxonomy count.
    assert!(read("docs/verification.md").contains("57 hardware-independent"));
    // R1: the fabricated count is gone.
    let evidence077 = read("docs/evidence/077.md");
    assert!(!evidence077.contains("197"));
    assert!(evidence077.contains("8 NAMED regression shapes"));
    // R11: the normative doc distinguishes the implemented floor.
    let threat = read("THREAT_MODEL.md");
    assert!(threat.contains("ARE implemented and enforced"));
}

#[test]
fn the_record_cannot_be_neutered() {
    let review = read("docs/release/adversarial-release-review.md");
    // Both reviewer mandates exist (the independence is part of the
    // evidence, not a claim).
    assert!(review.contains("evidence auditor"));
    assert!(review.contains("bypass hunter"));
    assert!(review.contains("eaf6a58"));
    // The disclosure of the advocated limits is present.
    assert!(review.contains("runtime-aliased dispatch"));
    assert!(review.contains("variant A"));
}
