#![forbid(unsafe_code)]
//! Acceptance tests for issue #76 / work item 076: the air-gapped
//! trust-update design — the import-ledger mechanic with named,
//! separately-counted refusals, rotation-bound re-verification, and
//! no online/unsigned fallback.

use sovereign::airgate::{AirgateError, ImportClaim, ImportLedger};

const ARTIFACT: &str = "sha256:3a1f00c2a5b32249abd43ad2bb2b77a1c9054b1d5d0e2a41b7f8ee7cbbdb0e11";

fn claim(expires_at_tick: u64, generation: u64) -> ImportClaim {
    ImportClaim::new(ARTIFACT, generation, expires_at_tick).expect("claim")
}

// ---------------------------------------------------------------------------
// The happy import: evidence complete under the current generation.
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
    assert_eq!(ledger.live_expiry_of(ARTIFACT), Some(900));
}

// ---------------------------------------------------------------------------
// The rotation procedure COMPLETES: re-verification after rotation.
// ---------------------------------------------------------------------------

#[test]
fn rotation_reverification_completes_for_imported_artifacts() {
    let mut ledger = ImportLedger::new();
    ledger.rotate(2).expect("rotation");
    ledger
        .record_import(claim(500, 2), 100)
        .expect("imported at gen 2");
    // Rotate: the artifact's evidence is now stale; re-verify under
    // the new generation — THE PROCEDURE the design describes, which
    // previously could never complete (the fresh-review C1).
    ledger.rotate(4).expect("rotation");
    let renewed = ledger
        .record_import(claim(1500, 4), 200)
        .expect("re-verified under the newer bundle");
    assert_eq!(renewed.bundle_generation(), 4);
    assert_eq!(renewed.ordinal(), 2);
    // The live expiry extended FORWARD.
    assert_eq!(ledger.live_expiry_of(ARTIFACT), Some(1500));
    // The EXPIRED artifact renews too: a fresh (digest, current) pair
    // audits normally even though the artifact's old record expired.
    ledger.rotate(5).expect("rotation");
    let renewal = ledger
        .record_import(claim(2000, 5), 1800)
        .expect("the expired artifact renews under the new generation");
    assert_eq!(renewal.bundle_generation(), 5);
    assert_eq!(ledger.live_expiry_of(ARTIFACT), Some(2000));
}

#[test]
fn wrong_generations_expire_and_duplicates_refuse_in_their_own_classes() {
    let mut ledger = ImportLedger::new();
    ledger.rotate(4).expect("rotation");
    // An OLD generation is stale: named, counted.
    assert!(
        matches!(
            ledger.record_import(claim(900, 2), 100),
            Err(AirgateError::StaleOrExpiredEvidence { .. })
        ),
        "old generation must refuse as stale"
    );
    // A FUTURE generation (pre-rotation relabeling) refuses with the
    // SAME named class — `rotate` is the only way a generation becomes
    // current (the fresh-review H3: the one-directional check
    // previously ACCEPTED future generations).
    assert!(
        matches!(
            ledger.record_import(claim(900, 6), 100),
            Err(AirgateError::StaleOrExpiredEvidence { .. })
        ),
        "future generation must refuse as unrotated"
    );
    assert_eq!(ledger.refused_accounting().stale_or_expired, 2);
    // Expired evidence: named, counted.
    assert!(matches!(
        ledger.record_import(claim(50, 4), 100),
        Err(AirgateError::StaleOrExpiredEvidence { .. })
    ));
    // The first exchange audits the pair.
    ledger.record_import(claim(900, 4), 100).expect("audited");
    // The SAME (digest, generation) with a NON-forward expiry: the
    // dedicated duplicate class (the fresh-review H2: previously
    // collapsed into missing-metadata/MalformedLedger).
    assert_eq!(
        ledger.record_import(claim(900, 4), 100),
        Err(AirgateError::DuplicateRefused)
    );
    // A BACKWARD expiry extension also refuses (expiries extend only
    // forward within a generation).
    assert_eq!(
        ledger.record_import(claim(500, 4), 100),
        Err(AirgateError::DuplicateRefused)
    );
    // A FORWARD extension re-verifies and moves the live expiry.
    ledger
        .record_import(claim(1200, 4), 100)
        .expect("the forward extension re-verifies");
    assert_eq!(ledger.live_expiry_of(ARTIFACT), Some(1200));
    // The refusal classes carry SEPARATE counters (the fresh-review
    // H2: the tuple collapsed duplicates into missing-metadata).
    let counts = ledger.refused_accounting();
    assert_eq!(counts.duplicate, 2);
    assert_eq!(counts.stale_or_expired, 3);
    assert_eq!(
        counts.missing_metadata, 0,
        "the ledger never sees a claim the constructor refused"
    );
}

// ---------------------------------------------------------------------------
// Unaudited bulk refuses; missing metadata refuses at the boundary.
// ---------------------------------------------------------------------------

#[test]
fn unaudited_imports_refuse_and_never_fallback_to_online() {
    let mut ledger = ImportLedger::new();
    // A bulk import without per-artifact evidence is refused with its
    // OWN named count. There is NO code path that then imports
    // without evidence: the only entrypoints are record_import and
    // refuse_unaudited_bulk, and no online/unsigned fallback surface
    // exists.
    ledger.refuse_unaudited_bulk();
    ledger.refuse_unaudited_bulk();
    let counts = ledger.refused_accounting();
    assert_eq!(counts.unaudited, 2);
    assert_eq!(counts.duplicate, 0);
    assert_eq!(ledger.imported_count(), 0);
    assert!(!ledger.contains(ARTIFACT));
}

#[test]
fn missing_trust_metadata_refuses_at_claim_construction() {
    // A non-canonical digest refuses AT CLAIM CONSTRUCTION (the ledger
    // never sees the request — the enforcement boundary is
    // disclosed). Mutable tags, empty strings, over-cap generations
    // and zero expiries all refuse.
    assert_eq!(
        ImportClaim::new("latest", 1, 100),
        Err(AirgateError::MissingTrustMetadata)
    );
    assert!(ImportClaim::new("", 1, 100).is_err());
    assert!(ImportClaim::new(ARTIFACT, 0, 100).is_err());
    assert!(ImportClaim::new(ARTIFACT, 4097, 100).is_err());
    assert!(ImportClaim::new(ARTIFACT, 1, 0).is_err());
}

// ---------------------------------------------------------------------------
// Rotation is explicit, strictly forward, counted, and capped.
// ---------------------------------------------------------------------------

#[test]
fn rotations_are_explicit_forward_and_counted() {
    let mut ledger = ImportLedger::new();
    ledger.rotate(10).expect("rotation");
    assert_eq!(ledger.current_generation(), 10);
    // Equal and lower refuse (counted in the rotations class).
    assert_eq!(ledger.rotate(10), Err(AirgateError::MalformedLedger));
    assert_eq!(ledger.rotate(5), Err(AirgateError::MalformedLedger));
    assert_eq!(ledger.refused_accounting().rotations, 2);
    assert_eq!(
        ledger.current_generation(),
        10,
        "the refusals never moved the generation"
    );
    // The ceiling: rotation past MAX_BUNDLE_GENERATION refuses; the
    // generation stays (the fresh-review LOW-6: the ceiling is
    // enforced and disclosed).
    assert_eq!(ledger.rotate(4097), Err(AirgateError::MalformedLedger));
    assert_eq!(ledger.current_generation(), 10);
    // Forward rotation still works.
    ledger.rotate(20).expect("forward rotation");
    assert_eq!(ledger.current_generation(), 20);
}
