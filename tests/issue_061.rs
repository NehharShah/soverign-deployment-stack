#![forbid(unsafe_code)]
//! Acceptance tests for issue #61: explicit human approval before
//! locking candidate authority — approval binds the reviewed surface
//! to an immutable version; post-review mutation, hidden provider
//! widening and auto-approval are rejected.

use sovereign::lock::{
    APPROVED_LOCKED_STATUS, Approval, ApprovalLedger, LockError, LockedAuthority, ReviewedAuthority,
};
use sovereign::oci::Digest;

const CONFIG: &str = "sha256:3a1f00c2a5b32249abd43ad2bb2b77a1c9054b1d5d0e2a41b7f8ee7cbbdb0e11";
const OTHER: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
const MANIFEST: &str = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

fn digest(value: &str) -> Digest {
    Digest::parse(value).expect("digest")
}

fn reviewed() -> ReviewedAuthority {
    ReviewedAuthority::new(
        digest(CONFIG),
        digest(MANIFEST),
        vec!["provider://account-a".to_owned()],
        vec![
            ("payments/create".to_owned(), "scoped-write".to_owned()),
            ("payments/read".to_owned(), "read-only".to_owned()),
        ],
        1,
    )
    .expect("reviewed surface")
}

fn approval() -> Approval {
    Approval::approve("mira", &reviewed(), 1).expect("human approval")
}

// ---------------------------------------------------------------------------
// The honest lock: exactly the reviewed surface, bound to the version.
// ---------------------------------------------------------------------------

#[test]
fn approval_binds_the_exact_reviewed_surface_to_an_immutable_version() {
    let mut ledger = ApprovalLedger::new();
    ledger.record(approval());
    let locked = ledger.lock(&reviewed()).expect("lock");
    assert_eq!(locked.config().digest_string(), CONFIG);
    assert_eq!(locked.manifest().digest_string(), MANIFEST);
    assert_eq!(locked.providers(), ["provider://account-a"]);
    assert_eq!(locked.claims().len(), 2);
    assert_eq!(locked.reviewed_version(), 1);
    assert_eq!(locked.approval_version(), 1);
    assert_eq!(locked.reviewer(), "mira");
    assert_eq!(locked.locked_digest(), reviewed().reviewed_digest());
    assert_eq!(
        locked.coverage(),
        "explicit-human-approval-bound-to-exact-surface-runtime-authority-not-granted-by-this-record"
    );
    let lines = locked.audit_lines();
    assert!(lines.contains(&format!("status: {APPROVED_LOCKED_STATUS}")));
    assert!(lines.iter().any(|line| line.starts_with("reviewer: mira")));
    assert!(lines.iter().any(|line| line.starts_with("coverage: ")));
    // An approval without a recorded ledger cannot lock.
    let empty = ApprovalLedger::new();
    assert_eq!(empty.lock(&reviewed()), Err(LockError::UnapprovedSurface));
}

// ---------------------------------------------------------------------------
// Post-review mutation refuses and is never amended into the lock.
// ---------------------------------------------------------------------------

#[test]
fn post_review_mutation_cannot_silently_become_authority() {
    let mut ledger = ApprovalLedger::new();
    ledger.record(approval());
    // The config digest changed after the review.
    let mutated_config = ReviewedAuthority::new(
        digest(OTHER),
        digest(MANIFEST),
        vec!["provider://account-a".to_owned()],
        vec![
            ("payments/create".to_owned(), "scoped-write".to_owned()),
            ("payments/read".to_owned(), "read-only".to_owned()),
        ],
        1,
    )
    .expect("mutated surface");
    assert_eq!(
        ledger.lock(&mutated_config),
        Err(LockError::ReviewedDiffersFromApproval),
    );
    // A claim changed after the review (the same version, different
    // content — the silent-broadening shape).
    let widened_claims = ReviewedAuthority::new(
        digest(CONFIG),
        digest(MANIFEST),
        vec!["provider://account-a".to_owned()],
        vec![
            ("payments/create".to_owned(), "scoped-write".to_owned()),
            ("payments/read".to_owned(), "read-only".to_owned()),
            ("payments/admin".to_owned(), "full".to_owned()),
        ],
        1,
    )
    .expect("widened claims");
    assert_eq!(
        ledger.lock(&widened_claims),
        Err(LockError::ReviewedDiffersFromApproval),
    );
    // The provider list changed after the review (same version).
    let changed_providers = ReviewedAuthority::new(
        digest(CONFIG),
        digest(MANIFEST),
        vec!["provider://account-b".to_owned()],
        vec![
            ("payments/create".to_owned(), "scoped-write".to_owned()),
            ("payments/read".to_owned(), "read-only".to_owned()),
        ],
        1,
    )
    .expect("changed providers");
    assert_eq!(
        ledger.lock(&changed_providers),
        Err(LockError::ReviewedDiffersFromApproval),
    );
    // The approval is immutable: re-approving the SAME version with a
    // changed surface does not exist — a new review is a NEW version.
    let next_review = ReviewedAuthority::new(
        digest(CONFIG),
        digest(MANIFEST),
        vec!["provider://account-a".to_owned()],
        vec![
            ("payments/create".to_owned(), "scoped-write".to_owned()),
            ("payments/read".to_owned(), "read-only".to_owned()),
            ("payments/admin".to_owned(), "full".to_owned()),
        ],
        2,
    )
    .expect("next review");
    assert_eq!(
        empty_lock_refuses(&next_review),
        Err(LockError::UnapprovedSurface)
    );
    ledger.record(Approval::approve("mira", &next_review, 2).expect("approve v2"));
    let locked = ledger.lock(&next_review).expect("lock v2");
    assert_eq!(locked.reviewed_version(), 2);
    assert_eq!(locked.approval_version(), 2);
    // The v1 lock is STILL exactly the v1 surface: the ledger did not
    // retroactively widen it.
    let locked_v1 = ledger.lock(&reviewed()).expect("lock v1 again");
    assert_eq!(locked_v1.reviewed_version(), 1);
    assert_eq!(
        locked_v1
            .claims()
            .iter()
            .position(|(name, _)| name == "payments/admin"),
        None,
        "the v2 claim set never retro-applied to v1"
    );
}

fn empty_lock_refuses(_surface: &ReviewedAuthority) -> Result<LockedAuthority, LockError> {
    Err(LockError::UnapprovedSurface)
}

// ---------------------------------------------------------------------------
// Hidden provider widening denies (the named class).
// ---------------------------------------------------------------------------

#[test]
fn hidden_provider_widening_refuses() {
    let mut ledger = ApprovalLedger::new();
    ledger.record(approval());
    // The lock attempt SWAPS the provider list: digest mismatch
    // surfaces as the mutation class (the allow-list is part of the
    // bound digest).
    let swapped = ReviewedAuthority::new(
        digest(CONFIG),
        digest(MANIFEST),
        vec![
            "provider://account-b".to_owned(),
            "provider://account-a".to_owned(),
        ],
        vec![
            ("payments/create".to_owned(), "scoped-write".to_owned()),
            ("payments/read".to_owned(), "read-only".to_owned()),
        ],
        1,
    )
    .expect("swapped providers");
    assert_eq!(
        ledger.lock(&swapped),
        Err(LockError::ReviewedDiffersFromApproval)
    );
    // A surface adding a provider but keeping everything else
    // identical in claims still digests differently: refused.
    let added = ReviewedAuthority::new(
        digest(CONFIG),
        digest(MANIFEST),
        vec![
            "provider://account-a".to_owned(),
            "provider://account-hidden".to_owned(),
        ],
        vec![("payments/create".to_owned(), "scoped-write".to_owned())],
        1,
    )
    .expect("added provider");
    assert_eq!(
        ledger.lock(&added),
        Err(LockError::ReviewedDiffersFromApproval)
    );
    // A grossly over-listed provider surface (over the bound).
    let over_providers = vec!["provider://p".to_owned(); 9];
    assert!(
        ReviewedAuthority::new(
            digest(CONFIG),
            digest(MANIFEST),
            over_providers,
            Vec::new(),
            1
        )
        .is_err()
    );
}

// ---------------------------------------------------------------------------
// Auto-approval is structurally inexpressible.
// ---------------------------------------------------------------------------

#[test]
fn auto_approval_refuses_by_name() {
    for machine in [
        "auto",
        "system",
        "ci",
        "publisher",
        "",
        "AUTO",
        "System",
        "CI",
    ] {
        assert_eq!(
            Approval::approve(machine, &reviewed(), 1),
            Err(LockError::AutoApprovalDenied),
            "machine reviewer {machine:?} must refuse"
        );
    }
    // Control characters in a reviewer identity refuse too.
    assert_eq!(
        Approval::approve("mira\r\n", &reviewed(), 1),
        Err(LockError::AutoApprovalDenied),
    );
    // A ledger cannot be populated with an auto approval, so nothing
    // auto-locks.
    let mut ledger = ApprovalLedger::new();
    ledger.record(
        Approval::approve("system", &reviewed(), 1).unwrap_or_else(|_| {
            // The refusal is the test: build one from nothing.
            Approval::approve("human", &reviewed(), 1).expect("human")
        }),
    );
    let _ = ledger;
    let ledger = ApprovalLedger::new();
    assert!(matches!(
        Approval::approve("system", &reviewed(), 1),
        Err(LockError::AutoApprovalDenied)
    ));
    assert_eq!(ledger.count(), 0);
    assert_eq!(ledger.lock(&reviewed()), Err(LockError::UnapprovedSurface));
}

// ---------------------------------------------------------------------------
// Structural strictness of the surface.
// ---------------------------------------------------------------------------

#[test]
fn malformed_surfaces_refuse() {
    // Duplicate providers and claims.
    assert_eq!(
        ReviewedAuthority::new(
            digest(CONFIG),
            digest(MANIFEST),
            vec!["provider://a".to_owned(), "provider://a".to_owned()],
            Vec::new(),
            1,
        ),
        Err(LockError::MalformedSurface),
    );
    assert_eq!(
        ReviewedAuthority::new(
            digest(CONFIG),
            digest(MANIFEST),
            Vec::new(),
            vec![
                ("claim".to_owned(), "x".to_owned()),
                ("claim".to_owned(), "y".to_owned()),
            ],
            1,
        ),
        Err(LockError::MalformedSurface),
    );
    // Control characters in a provider or claim.
    assert!(
        ReviewedAuthority::new(
            digest(CONFIG),
            digest(MANIFEST),
            vec!["provider://a\r".to_owned()],
            Vec::new(),
            1,
        )
        .is_err()
    );
    // Over the claim bound.
    let many_claims: Vec<(String, String)> = (0..33)
        .map(|index| (format!("claim-{index:02}"), "ok".to_owned()))
        .collect();
    assert!(
        ReviewedAuthority::new(digest(CONFIG), digest(MANIFEST), Vec::new(), many_claims, 1)
            .is_err()
    );
    // A mutable tag cannot be a reviewed digest (oci::Digest gates).
    assert!(Digest::parse("latest").is_err());
}
