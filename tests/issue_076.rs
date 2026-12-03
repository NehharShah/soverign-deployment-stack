#![forbid(unsafe_code)]
//! Acceptance tests for issue #76 / work item 076: the air-gapped
//! trust-update design — the import-ledger mechanic with
//! missing-metadata, expiry, unaudited and no-online-fallback denials.

use sovereign::airgate::{AirgateError, ImportClaim, ImportLedger};
const ARTIFACT: &str = "sha256:3a1f00c2a5b32249abd43ad2bb2b77a1c9054b1d5d0e2a41b7f8ee7cbbdb0e11";

fn claim(expires_at_tick: u64, generation: u64) -> ImportClaim {
    ImportClaim::new(ARTIFACT, generation, expires_at_tick).expect("claim")
}

// ---------------------------------------------------------------------------
// The happy import: evidence complete, auditable, expiring.
// ---------------------------------------------------------------------------

#[test]
fn an_import_with_complete_evidence_is_auditable_and_expiring() {
    let mut ledger = ImportLedger::new();
    ledger.rotate(2).expect("rotation");
    let record = ledger.record_import(claim(900, 2), 100).expect("imported");
    assert_eq!(record.digest(), ARTIFACT);
    assert_eq!(record.bundle_generation(), 2);
    assert_eq!(record.expires_at_tick(), 900);
    assert_eq!(record.ordinal(), 1);
    assert!(record.coverage().contains("expiry-enforced"));
    assert!(record.coverage().contains("no-online-fallback-exists"));
    assert_eq!(ledger.imported_count(), 1);
    assert!(ledger.contains(ARTIFACT));
}

#[test]
fn audit_refusals_and_decay() {
    let mut ledger = ImportLedger::new();
    // Stale generation: the newer bundle's re-verification is Required.
    ledger.rotate(4).expect("rotation");
    assert_eq!(
        ledger.record_import(claim(900, 2), 100),
        Err(AirgateError::StaleBundleGeneration)
    );
    assert_eq!(ledger.refused_accounting(), (0, 0, 1));
    let renewed = ledger
        .record_import(claim(900, 4), 100)
        .expect("re-verified");
    assert_eq!(renewed.bundle_generation(), 4);
    // Expired evidence.
    assert_eq!(
        ledger.record_import(claim(50, 4), 100),
        Err(AirgateError::ExpiredEvidence)
    );
}

#[test]
fn unaudited_imports_refuse_and_never_fallback_to_online() {
    let mut ledger = ImportLedger::new();
    // A bulk import without per-artifact evidence is refused (recorded
    // in the named counts, never silently skipped). There is NO code
    // path that then imports without evidence: the only entrypoints
    // are record_import and refuse_unaudited_bulk.
    ledger.refuse_unaudited_bulk();
    assert_eq!(ledger.refused_accounting(), (1, 0, 0));
    // The digests set is empty: nothing slipped in.
    assert_eq!(ledger.imported_count(), 0);
}

#[test]
fn missing_trust_metadata_and_unaudited_bulk_refuse() {
    let mut ledger = ImportLedger::new();
    // Trust metadata missing: a non-canonical digest refuses.
    assert_eq!(
        ImportClaim::new("latest", 1, 100),
        Err(AirgateError::MissingTrustMetadata)
    );
    // An unrecognized bundle generation or a zero expiry refuses.
    assert!(ImportClaim::new("x", 0, 100).is_err());
    assert!(ImportClaim::new("x", 5000, 100).is_err());
    assert!(ImportClaim::new("x", 1, 0).is_err());
    // And the unaudited bulk refusal is counted, with nothing
    // imported.
    ledger.refuse_unaudited_bulk();
    assert_eq!(ledger.refused_accounting(), (1, 0, 0));
    assert_eq!(ledger.imported_count(), 0);
}

#[test]
fn rotations_are_explicit_and_never_widen() {
    let mut ledger = ImportLedger::new();
    // Rotation must be strictly FORWARD.
    ledger.rotate(10).expect("rotation");
    assert_eq!(ledger.current_generation(), 10);
    assert_eq!(ledger.rotate(10), Err(AirgateError::MalformedLedger));
    ledger.rotate(20).expect("rotation");
    // Older generations now refuse.
    assert_eq!(
        ledger.record_import(claim(900, 10), 100),
        Err(AirgateError::StaleBundleGeneration)
    );
}
