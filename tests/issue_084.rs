#![forbid(unsafe_code)]
//! Acceptance pins for issue #82 / work item 084: the attack-matrix
//! aggregate. The authoritative row table lives in
//! docs/security/attack-matrix.md and is executed by the Python
//! aggregator (tests/kvm/issue_084.py — the KVM leg; the per-row suites
//! carry their own Rust/KVM evidence). These pins lock the CONTRACT the
//! aggregation depends on: the table shape, the stable 20-row id set,
//! the closed invariant vocabulary per row, and the wiring that makes
//! the aggregate actually runnable (`just test-kvm`, the corpus tests).
//! A doc row edit that breaks the aggregator fails HERE in Rust CI too.

use std::fs;
use std::path::Path;

fn read(path: &str) -> String {
    fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(path))
        .expect("the matrix document exists")
}

#[test]
fn the_matrix_table_keeps_its_contract() {
    let doc = read("docs/security/attack-matrix.md");
    let rows: Vec<&str> = doc
        .lines()
        .filter(|line| line.trim().starts_with("| AT-"))
        .collect();
    assert_eq!(rows.len(), 20, "the matrix has 20 stable rows");
    for (index, row) in rows.iter().enumerate() {
        let id = format!("AT-{:03}", index + 1);
        assert!(
            row.trim().starts_with(&format!("| {id} |")),
            "row {index} is not the stable id {id}"
        );
        // Six columns.
        let cells: Vec<&str> = row.trim().trim_matches('|').split('|').collect();
        assert_eq!(cells.len(), 6, "{id} must keep six columns: {row}");
        // The invariant column stays in the closed INV-001..015
        // vocabulary (the doc writes bare numbers, comma-separated).
        let invariants = cells[4].trim();
        assert!(!invariants.is_empty(), "{id} has no invariant column data");
        for token in invariants.split(',') {
            let token = token.trim().trim_start_matches("INV-");
            let number: u32 = token
                .parse()
                .unwrap_or_else(|_| panic!("{id} has a non-numeric invariant token {token:?}"));
            assert!(
                (1..=15).contains(&number),
                "{id} cites invariant outside the closed INV-001..015 set: {number}"
            );
        }
        // Cited work items are the repo's internal numbering.
        for token in cells[5].trim().split(',') {
            let token = token.trim();
            let number: u32 = token
                .parse()
                .unwrap_or_else(|_| panic!("{id} has a non-numeric work item {token:?}"));
            assert!(
                (1..=100).contains(&number),
                "{id} cites an out-of-range work item: {number}"
            );
        }
    }
}

#[test]
fn the_aggregator_and_corpus_are_wired() {
    // The aggregator exists and declares the honest-guest-leg policy
    // (absence of hardware FAILS the guest leg — never a skip).
    let aggregator = read("tests/kvm/issue_084.py");
    assert!(aggregator.contains("SOVEREIGN_KVM_TEST_HOST"));
    assert!(aggregator.contains("never a skip"));
    // The justfile guest recipe includes the aggregate.
    let justfile = read("justfile");
    assert!(
        justfile.contains("python3 tests/kvm/issue_084.py"),
        "test-kvm must run the 084 aggregator"
    );
    // The corpus tests exist (hardware-independent negative checks).
    let corpus = read("tests/kvm/test_issue_084.py");
    assert!(corpus.contains("issue_084 as matrix"));
    assert!(corpus.contains("def test_a_dangling_work_item_fails"));
}
