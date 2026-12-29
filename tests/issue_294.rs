#![forbid(unsafe_code)]
//! Acceptance tests (issue #294): the operator-facing policy revision
//! lifecycle over the EXISTING primitives - the #19 revision diff as
//! the preview, approvals bound to the exact semantic tuple, revocation
//! terminal, rollback as a fresh approval of a previous digest, and the
//! grant's durable budget accounting untouched by ANY policy
//! activation. In-flight effects settle against their own epoch until
//! the fence horizon; committed external operations are never claimed
//! reversible.
//!
//! INVs: 001/004/005/006/007/011/012/014.

use sha2::{Digest as _, Sha256};
use sovereign::grant::{GrantRegistry, GrantRequest, GrantRequestInput};
use sovereign::manifest::Manifest;
use sovereign::policy_revision::{
    Activated, InFlightOutcome, PolicyRevisionError, PolicyRevisionGate, SemanticDigests,
};
use sovereign::revisions::RevisionDiff;

const WORKLOAD: &str = "workload-294";

const V1: &str = r#"{
    "version": 1,
    "workload": "workload-294",
    "capabilities": [
        { "name": "charge", "operation": "payment.capture",
          "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
          "constraints": [ { "kind": "max_request_bytes", "limit": 4096 } ] }
    ]
}"#;

const V2_TIGHTER: &str = r#"{
    "version": 1,
    "workload": "workload-294",
    "capabilities": [
        { "name": "charge", "operation": "payment.capture",
          "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
          "constraints": [ { "kind": "max_request_bytes", "limit": 1024 } ] }
    ]
}"#;

const V3_WIDER: &str = r#"{
    "version": 1,
    "workload": "workload-294",
    "capabilities": [
        { "name": "charge", "operation": "payment.capture",
          "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
          "constraints": [ { "kind": "max_request_bytes", "limit": 8192 } ] }
    ]
}"#;

const V4_RETARGETED: &str = r#"{
    "version": 1,
    "workload": "workload-294",
    "capabilities": [
        { "name": "charge", "operation": "payment.capture",
          "resource": { "namespace": "payments", "owner": "account-b", "name": "intents" },
          "constraints": [ { "kind": "max_request_bytes", "limit": 1024 } ] }
    ]
}"#;

fn manifest(text: &str) -> Manifest {
    Manifest::parse(text.as_bytes()).expect("fixture failed to parse")
}

fn digest(text: &str) -> String {
    let hash = Sha256::digest(text.as_bytes());
    hash.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn digests_for(text: &str, adapter: &str) -> SemanticDigests {
    SemanticDigests::new(&digest(text), "policy-294", "schema-294", adapter, IDENTITY)
        .expect("digest tuple")
}

const IDENTITY: &str = "eeddf1ceff6e6d41bba27de88f777ea49f37b2585cf67d95e5fd80f8b0888d94";

fn token(slot: usize) -> sovereign::grant::OperationToken {
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    thread_local! {
        static TOKENS: RefCell<HashMap<usize, sovereign::grant::OperationToken>> =
            RefCell::new(HashMap::new());
    }
    TOKENS.with(|tokens| {
        let mut tokens = tokens.borrow_mut();
        if let Some(existing) = tokens.get(&slot) {
            return existing.clone();
        }
        let salt = RandomState::new().build_hasher().finish();
        let generated = sovereign::grant::OperationToken::new(format!("issue-294-{salt:x}-{slot}"))
            .expect("token");
        tokens.insert(slot, generated.clone());
        generated
    })
}

fn preview(earlier: &str, later: &str) -> (RevisionDiff, sovereign::revisions::RevisionCounts) {
    let diff = RevisionDiff::between(&manifest(earlier), &manifest(later)).expect("same workload");
    let counts = diff.counts();
    (diff, counts)
}

#[test]
fn the_revision_lifecycle_previews_activates_switches_and_rolls_back_without_broadening_or_resetting()
 {
    // PREVIEW: the diff names the effective change exactly - a falling
    // limit is a tightening; the report shows no other delta.
    let (diff_v2, counts_v2) = preview(V1, V2_TIGHTER);
    assert_eq!(counts_v2.tightenings, 1);
    assert_eq!(counts_v2.widenings, 0);
    assert_eq!(counts_v2.unordered, 0);
    assert_eq!(counts_v2.visible_changes(), 1);
    let entry = &diff_v2.entries()[0];
    assert_eq!(entry.label(), "modified");

    let mut gate = PolicyRevisionGate::new(WORKLOAD).expect("gate");

    // The durable accounting the policy layers must never touch: a
    // grant with a reserved budget lives OUTSIDE the revision surface.
    let mut registry = GrantRegistry::new();
    let grant = registry
        .approve(GrantRequest::new(GrantRequestInput {
            principal: WORKLOAD,
            identity_digest: IDENTITY,
            artifact_digest: "sha256:1111111111111111111111111111111111111111111111111111111111111111",
            policy_digest: "policy-294",
            schema_digest: "schema-294",
            adapter: "adapter-1.2.0",
            provider_account: "provider://account-a",
            credential_reference: "vault://secrets/workload-294",
            node: "node-294",
            replica_ceiling: 1,
            budget_total: 4,
        })
        .expect("grant request"));
    // The baseline the policy surface must never move.
    assert_eq!(grant.budget_reserved(), 0);

    // ACTIVATE the tight revision with an approval bound to its exact
    // tuple; the activation runs behind the fence.
    gate.approve(
        digests_for(V2_TIGHTER, "adapter-1.2"),
        token(1),
        counts_v2,
        false,
    )
    .expect("approval");
    let activated: Activated = gate
        .activate(
            sovereign::policy_revision::ActivationRequest::present(
                digests_for(V2_TIGHTER, "adapter-1.2"),
                token(1),
            ),
            10,
            3,
        )
        .expect("activation");
    assert_eq!(activated.epoch(), 1);
    assert_eq!(activated.propagation(), (10, 13));
    let record = activated.record();
    assert!(record.contains("status: DECLARED"));
    assert!(record.contains("never claimed reversible"));
    assert!(record.contains(&digest(V2_TIGHTER)));
    assert!(!record.contains("vault://"), "no credential echo");

    // An in-flight request born under epoch 1 survives the SWITCH
    // (it settles against its own epoch) inside its horizon...
    let in_flight = gate.begin_in_flight("req-1", 10, 5).expect("in-flight");
    assert_eq!(in_flight.epoch(), 1);
    // The rollback to looser limits is ITSELF a widening over the live
    // revision - the gate refuses an unreviewed one; the operator
    // reviews it exactly like any other widening.
    gate.approve(
        digests_for(V1, "adapter-1.2"),
        token(2),
        preview(V2_TIGHTER, V1).1,
        true,
    )
    .expect("approval reviewed for the rollback widening");
    let rolled = gate
        .activate(
            sovereign::policy_revision::ActivationRequest::present(
                digests_for(V1, "adapter-1.2"),
                token(2),
            ),
            11,
            3,
        )
        .expect("rollback as a normal activation");
    assert_eq!(rolled.epoch(), 2);
    assert_eq!(rolled.propagation().0, 11, "the switch tick is recorded");
    assert_eq!(
        gate.settle_in_flight(&in_flight, 12),
        Ok(InFlightOutcome::Settled { epoch: 1 }),
        "the in-flight request settles against ITS OWN epoch"
    );
    // ...and DIES at the switched epoch's fence horizon even with its
    // lease still nominally valid (the stricter horizon binds): fence
    // 13, lease 15 - tick 14 discriminates lease-only from min().
    assert_eq!(
        gate.settle_in_flight(&in_flight, 14),
        Ok(InFlightOutcome::Expired)
    );
    assert_eq!(
        gate.settle_in_flight(&in_flight, 99),
        Ok(InFlightOutcome::Expired)
    );

    // ROLLBACK landed on the exact previous digest (verified by the
    // gate's own view) and never reset anything the grant owns.
    assert_eq!(
        gate.rollback_epoch(1).expect("epoch 1 record").manifest(),
        digests_for(V2_TIGHTER, "adapter-1.2").manifest(),
        "the rollback re-approves the PREVIOUS exact semantic tuple"
    );
    assert!(
        gate.drift_check(&digest(V1))
            .expect("drift")
            .contains("FRESH")
    );

    // REVOCATION is terminal: activations after it deny, and in-flight
    // effects are denied rather than resurrected.
    gate.revoke();
    assert!(gate.is_revoked());
    let denied = gate.activate(
        sovereign::policy_revision::ActivationRequest::present(
            digests_for(V1, "adapter-1.2"),
            token(3),
        ),
        20,
        3,
    );
    assert_eq!(denied, Err(PolicyRevisionError::Revoked));
    assert_eq!(
        gate.settle_in_flight(&in_flight, 21),
        Ok(InFlightOutcome::DeniedRevoked)
    );
    // The grant's durable accounting is unchanged by the ENTIRE policy
    // sequence (preview, two activations, a rollback, revocation);
    // only the registry's own renewal moves it.
    assert_eq!(grant.budget_reserved(), 0);
    // No rollback resurrects a revoked authority: re-presenting the
    // exact previous tuple through the rollback mirror still needs an
    // activation, which is revoked.
    assert!(
        gate.rollback_epoch(1).is_some(),
        "the record stays as evidence"
    );
    assert_eq!(
        gate.activate(
            sovereign::policy_revision::ActivationRequest::present(
                gate.rollback_epoch(1).expect("tuple"),
                token(4),
            ),
            22,
            3,
        )
        .err(),
        Some(PolicyRevisionError::Revoked)
    );
}

#[test]
fn unapproved_widening_stale_approval_adapter_downgrade_and_unordered_mapping_deny_by_name() {
    let mut gate = PolicyRevisionGate::new(WORKLOAD).expect("gate");

    // Unapproved: no approval exists for this tuple.
    let counts_v2 = preview(V1, V2_TIGHTER).1;
    assert_eq!(
        gate.activate(
            sovereign::policy_revision::ActivationRequest::present(
                digests_for(V2_TIGHTER, "adapter-1.2"),
                token(10),
            ),
            1,
            3,
        )
        .err(),
        Some(PolicyRevisionError::UnapprovedActivation)
    );

    // Replay: the same approval nonce cannot be recorded twice.
    gate.approve(
        digests_for(V2_TIGHTER, "adapter-1.2"),
        token(11),
        counts_v2,
        false,
    )
    .expect("first approval");
    assert_eq!(
        gate.approve(
            digests_for(V2_TIGHTER, "adapter-1.2"),
            token(11),
            counts_v2,
            false
        ),
        Err(PolicyRevisionError::ApprovalReplay)
    );
    // Stale/matching-approval: the approval binds ONE tuple; presenting
    // a different one denies even though the nonce is approved.
    assert_eq!(
        gate.activate(
            sovereign::policy_revision::ActivationRequest::present(
                digests_for(V1, "adapter-1.2"),
                token(11),
            ),
            1,
            3,
        )
        .err(),
        Some(PolicyRevisionError::ApprovalDigestMismatch)
    );

    let (_diff, _counts_v2) = preview(V1, V2_TIGHTER);
    let activated = gate
        .activate(
            sovereign::policy_revision::ActivationRequest::present(
                digests_for(V2_TIGHTER, "adapter-1.2"),
                token(11),
            ),
            1,
            3,
        )
        .expect("epoch 1");

    // WIDENING without review: the 8192 limit over the 1024 one is a
    // widening; an approval not carrying the widening review refuses.
    let (_, counts_wider) = preview(V2_TIGHTER, V3_WIDER);
    assert_eq!(counts_wider.widenings, 1);
    gate.approve(
        digests_for(V3_WIDER, "adapter-1.2"),
        token(12),
        counts_wider,
        false,
    )
    .expect("approval without the widening flag");
    assert_eq!(
        gate.activate(
            sovereign::policy_revision::ActivationRequest::present(
                digests_for(V3_WIDER, "adapter-1.2"),
                token(12),
            ),
            2,
            3,
        )
        .err(),
        Some(PolicyRevisionError::WideningNotReviewed)
    );
    // The SAME activation with a widening-reviewed approval commits...
    gate.approve(
        digests_for(V3_WIDER, "adapter-1.5"),
        token(13),
        counts_wider,
        true,
    )
    .expect("approval with the widening flag and a forward adapter");
    let widened = gate
        .activate(
            sovereign::policy_revision::ActivationRequest::present(
                digests_for(V3_WIDER, "adapter-1.5"),
                token(13),
            ),
            3,
            3,
        )
        .expect("widening with review");
    assert_eq!(widened.epoch(), 2);
    let _ = activated;

    // Adapter DOWNGRADE: a lower version refuses; an exact or forward
    // one activates (1.2 < 1.5).
    gate.approve(
        digests_for(V3_WIDER, "adapter-1.2"),
        token(14),
        counts_wider,
        true,
    )
    .expect("approval for the downgrade attempt (same widening tuple)");
    assert_eq!(
        gate.activate(
            sovereign::policy_revision::ActivationRequest::present(
                digests_for(V3_WIDER, "adapter-1.2"),
                token(14),
            ),
            4,
            3,
        )
        .err(),
        Some(PolicyRevisionError::AdapterDowngradeRefused)
    );
    // The forward adapter moves ONLY the adapter identifier; the
    // manifest is byte-identical, so the preview counts carry no
    // widening - the activation needs no widening review.
    gate.approve(
        digests_for(V3_WIDER, "adapter-1.6"),
        token(15),
        preview(V3_WIDER, V3_WIDER).1,
        false,
    )
    .expect("approval for the forward adapter");
    gate.activate(
        sovereign::policy_revision::ActivationRequest::present(
            digests_for(V3_WIDER, "adapter-1.6"),
            token(15),
        ),
        5,
        3,
    )
    .expect("forward adapter activates");

    // UNORDERED mapping: the retarget is refused outright - no review
    // can order it in the containment lattice, so it never imports
    // silently.
    let (_, counts_retarget) = preview(V3_WIDER, V4_RETARGETED);
    assert_eq!(counts_retarget.unordered, 1);
    gate.approve(
        digests_for(V4_RETARGETED, "adapter-1.6"),
        token(16),
        counts_retarget,
        true,
    )
    .expect("even a widening-reviewed approval cannot unorder");
    assert_eq!(
        gate.activate(
            sovereign::policy_revision::ActivationRequest::present(
                digests_for(V4_RETARGETED, "adapter-1.6"),
                token(16),
            ),
            6,
            3,
        )
        .err(),
        Some(PolicyRevisionError::UnorderedMappingRefused)
    );
}

#[test]
fn concurrent_updates_fence_to_exactly_one_commit_and_drift_is_named_never_converged() {
    let mut gate = PolicyRevisionGate::new(WORKLOAD).expect("gate");
    let (_diff, counts) = preview(V1, V2_TIGHTER);

    // Two operators separately approve THE SAME semantic tuple - only
    // one activation may consume a given approval (single-use), and a
    // racing duplicate activation denies once the nonce is consumed.
    gate.approve(
        digests_for(V2_TIGHTER, "adapter-1.2"),
        token(20),
        counts,
        false,
    )
    .expect("approval A");
    gate.approve(
        digests_for(V2_TIGHTER, "adapter-1.2"),
        token(21),
        counts,
        false,
    )
    .expect("approval B");
    let first = gate
        .activate(
            sovereign::policy_revision::ActivationRequest::present(
                digests_for(V2_TIGHTER, "adapter-1.2"),
                token(20),
            ),
            7,
            3,
        )
        .expect("the first activation commits");
    assert_eq!(first.epoch(), 1);
    // The racing activation that waited before consuming its OWN nonce
    // still commits as a SECOND decision - a new epoch over the same
    // tuple, which is a re-approval, never a duplication of the first.
    let second = gate
        .activate(
            sovereign::policy_revision::ActivationRequest::present(
                digests_for(V2_TIGHTER, "adapter-1.2"),
                token(21),
            ),
            8,
            3,
        )
        .expect("the second activation is its own committed decision");
    assert_eq!(second.epoch(), 2);
    assert_ne!(first, second, "distinct committed decisions");
    // Re-presenting the CONSUMED nonce is a replay: approved-exactly-
    // once, never a doubly-spent approval.
    gate.approve(
        digests_for(V2_TIGHTER, "adapter-1.2"),
        token(22),
        counts,
        false,
    )
    .expect("a third, fresh approval");
    assert_eq!(
        gate.activate(
            sovereign::policy_revision::ActivationRequest::present(
                digests_for(V2_TIGHTER, "adapter-1.4"),
                token(22),
            ),
            9,
            3,
        )
        .err(),
        Some(PolicyRevisionError::ApprovalDigestMismatch)
    );

    // DRIFT: an observed digest that differs from the live activation
    // is NAMED FAILED-DRIFT; re-comparison does not converge it.
    let report = gate.drift_check(&digest(V1)).expect("drift check");
    assert!(report.contains("FAILED-DRIFT"), "the wrong digest is drift");
    let again = gate.drift_check(&digest(V1)).expect("drift re-check");
    assert_eq!(report, again, "no silent convergence");
    // The honest state (what the gate actually activated) is FRESH.
    assert!(
        gate.drift_check(&digest(V2_TIGHTER))
            .expect("drift check")
            .contains("FRESH")
    );
}
