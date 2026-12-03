#![forbid(unsafe_code)]
//! Acceptance pins for issue #85 / work item 085: the release-gates
//! verification document. All TWENTY criteria must appear as table
//! rows; every row must cite evidence artifacts that exist; the
//! classification vocabulary is the closed INV-014 set; the
//! no-release-label and reporting-ownership statements must be
//! present; and nothing in the document may claim a release label or
//! fabricate a hardware measurement.

use std::{fs, path::Path};

fn read(path: &str) -> String {
    fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(path)).expect("exists")
}

#[test]
fn all_twenty_criteria_are_present_as_rows() {
    let gates = read("docs/release-gates.md");
    for criterion in [
        "ordinary application runs",
        "genuine RCE can be demonstrated",
        "attacker cannot obtain unrestricted network",
        "attacker cannot access cloud metadata",
        "attacker cannot retrieve broker-owned credentials",
        "attacker cannot modify immutable root",
        "attacker cannot persist executable compromise after replacement",
        "declared capabilities continue functioning",
        "undeclared capabilities are denied",
        "`sovereign prove` correctly describes maximum authority",
        "OCI artifacts work",
        "SPIFFE-compatible identity exists",
        "OTLP works",
        "Terraform works",
        "Tailscale is supported but optional",
        "fully self-hosted deployment is possible",
        "Kubernetes adoption path exists",
        "security limitations are clearly documented",
        "attack suite is automated",
        "architecture does not depend on Sovereign SaaS",
    ] {
        assert!(
            gates.contains(&format!("| {}", criterion)),
            "the criterion is not a verification row: {criterion}"
        );
        let rows = gates
            .lines()
            .filter(|line| line.starts_with("| ") && line.contains(criterion))
            .count();
        assert!(rows >= 1, "row missing for {criterion}");
    }
}

#[test]
fn every_row_cites_existing_evidence_and_classifies_honestly() {
    let gates = read("docs/release-gates.md");
    const VOCABULARY: &[&str] = &[
        "ENFORCED",
        "VERIFIED",
        "OBSERVED",
        "DECLARED",
        "UNKNOWN",
        "UNMET",
        "UNVERIFIED",
        "FAILED",
    ];
    let mut cited = 0usize;
    for line in gates.lines().filter(|line| line.starts_with("| ")) {
        let cells: Vec<&str> = line.trim_matches('|').split('|').collect();
        if cells.len() != 5 {
            continue; // header/separator/ownership lines
        }
        if cells[0].trim().parse::<u8>().is_err() {
            continue; // not a numbered criterion row
        }
        // The status cell uses ONLY the closed vocabulary words.
        let status = cells[3].trim();
        assert!(
            VOCABULARY.iter().any(|word| status.contains(word)),
            "an off-vocabulary status: {status} (row: {line})"
        );
        // A negated-membership backdoor ("NOT VERIFIED") also fails.
        assert!(
            !status.to_lowercase().contains("not ver"),
            "a negated status can smuggle the opposite meaning: {status}"
        );
        // Every evidence citation (docs/evidence/NNN.md) must exist.
        for token in cells[2].split_whitespace() {
            if let Some(rest) = token.strip_prefix("docs/evidence/") {
                let file = rest.trim_end_matches([',', ';']);
                let cited_path = Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("docs/evidence")
                    .join(file);
                // EVERY citation resolves: a cited doc that does not
                // exist is a broken verification claim, not a
                // silently-skipped number (the review's MEDIUM-4 hole).
                assert!(
                    cited_path.is_file(),
                    "the row cites a non-existent evidence doc: {file}"
                );
                cited += 1;
            }
        }
        assert!(
            !line.contains("startup_ready_seconds: ") && !line.contains("measured RPS of"),
            "a fabricated measurement in a gates row"
        );
    }
    // At least one EXISTING evidence citation per criterion row (20).
    assert!(
        cited >= 20,
        "every criterion row must cite existing evidence: {cited}"
    );
}

#[test]
fn the_no_release_label_and_ownership_statements_hold() {
    let gates = read("docs/release-gates.md");
    assert!(gates.contains("NOT a release label"));
    assert!(gates.contains("Reporting ownership"));
    assert!(gates.contains("bootstrap CI never counts as runtime validation"));
    // The document must NOT claim a release has been published or that a
    // label exists.
    assert!(!gates.to_lowercase().contains("released vX"));
    assert!(!gates.to_lowercase().contains("docker push"));
}

#[test]
fn the_criteria_document_is_linked_from_the_issue_evidence() {
    let evidence = read("docs/evidence/085.md");
    assert!(
        evidence.contains("docs/release-gates.md"),
        "the 085 evidence indexes the gates document"
    );
}
