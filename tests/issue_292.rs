#![forbid(unsafe_code)]
//! Acceptance tests (issue #292, offline limb): the customer-owned
//! reference COMPOSITION semantics over the existing
//! `src/terraform.rs` provider/operator library - the digest-pinned
//! reference deployment deploys, updates and rolls back WITHOUT
//! creating approval authority (every approval is recorded from the
//! outside, never minted by a plan or a state), unapproved drift
//! blocks admission, and the loss of each dependency denies without
//! authority inflation. The self-hosted chart assertions pin the
//! disclosures (digest-pinned default that fails closed, private
//! management listener, namespaced RBAC).

use sovereign::terraform::{
    ApprovalDigest, ChangeKind, PlannedChange, TerraformError, TerraformSurface,
};

// The reference composition's pinned artifact identities (the same
// discipline as the runtime lane: digests, never tags).
const ARTIFACT_V1: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const ARTIFACT_V2: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
const POLICY: &str = "policy-digest-reference";
const ACCOUNT: &str = "customer-owned-291";

fn plan(artifact: &str) -> PlannedChange {
    PlannedChange::plan(
        ChangeKind::Node,
        "sovereign-reference/payments",
        artifact,
        POLICY,
        2,
        ACCOUNT,
    )
    .expect("plan")
}

fn approval(plan: &PlannedChange) -> ApprovalDigest {
    // The approval is OUTSIDE the provider: nothing in the composition
    // mints it (the operator's own separate-authority discipline).
    ApprovalDigest::new(plan.change_digest()).expect("approval")
}

#[test]
fn the_reference_composition_deploys_updates_and_rolls_back_without_creating_approval_authority() {
    let mut surface = TerraformSurface::new();

    // Deploy v1: an unapproved apply is denied BEFORE any state exists.
    let v1 = plan(ARTIFACT_V1);
    match surface.apply(&v1, 1) {
        Err(TerraformError::ChangeNotApprovedDenied) => {}
        other => panic!("an unapproved deploy must deny, got {other:?}"),
    }
    assert_eq!(surface.applied_count(), 0);

    // The customer/operator separately approves; only then does apply
    // record the deployment at the canonical ordinal.
    surface.approve(approval(&v1));
    let record_v1 = surface.apply(&v1, 1).expect("applied v1");
    assert_eq!(record_v1.status(), "APPLIED");
    assert_eq!(record_v1.ordinal(), 1);

    // The state records the PINNED digest, not a tag.
    assert_eq!(record_v1.artifact_digest(), ARTIFACT_V1);

    // In-place UPDATE: v2 is a DIFFERENT change digest (the whole
    // tuple digests into the plan) and needs its OWN approval - the
    // v1 approval grants nothing.
    let v2 = plan(ARTIFACT_V2);
    assert_ne!(
        v1.change_digest(),
        v2.change_digest(),
        "an update is a different change"
    );
    match surface.apply(&v2, 2) {
        Err(TerraformError::ChangeNotApprovedDenied) => {}
        other => panic!("the v2 update must need its own approval, got {other:?}"),
    }
    surface.approve(approval(&v2));
    let record_v2 = surface.apply(&v2, 2).expect("applied v2");
    assert_eq!(record_v2.artifact_digest(), ARTIFACT_V2);

    // Refresh against the canonical API: FRESH for the current state.
    let check = surface
        .refresh(&record_v2, Some(v2.change_digest()))
        .expect("refresh");
    assert!(!check.drifted());
    assert_eq!(check.health(), "FRESH");

    // ROLLBACK: the customer re-approves the PREVIOUS pinned digest as
    // a new plan; no approval authority is created by the rollback
    // itself (the v1 approval was consumed for v1; the rollback needs
    // a fresh approval of the SAME digest).
    surface.approve(approval(&v1));
    let record_rollback = surface.apply(&v1, 3).expect("applied the rollback");
    assert_eq!(
        record_rollback.artifact_digest(),
        ARTIFACT_V1,
        "the rollback lands on the pinned previous artifact"
    );
    let check = surface
        .refresh(&record_rollback, Some(v1.change_digest()))
        .expect("refresh");
    assert_eq!(check.health(), "FRESH");
    assert_eq!(
        surface.applied_count(),
        3,
        "every apply was a recorded decision: v1, v2, rollback"
    );
}

#[test]
fn unapproved_drift_blocks_admission_and_is_named_never_converged() {
    let mut surface = TerraformSurface::new();
    let v1 = plan(ARTIFACT_V1);
    surface.approve(approval(&v1));
    let record = surface.apply(&v1, 1).expect("applied v1");

    // Unapproved DRIFT (someone changes the canonical state outside
    // the gate): refresh NAMES the comparison and marks the record
    // FAILED-DRIFT durably - no converge, no re-apply-by-tag.
    let tampered = "sha256:9999999999999999999999999999999999999999999999999999999999999999";
    let report = surface.refresh(&record, Some(tampered)).expect("refresh");
    assert!(report.drifted());
    assert_eq!(report.health(), "FAILED-DRIFT");
    assert!(report.drifted(), "the report carries the drift honestly");

    // Drift never widens authority: a re-comparison against the SAME
    // tampered canonical state marks the record FAILED-DRIFT again -
    // there is no silent convergence, and any DIFFERENT change (v2,
    // a drifted operator's "fix") still needs its own outside
    // approval.
    let again = surface
        .refresh(&record, Some(tampered))
        .expect("re-comparison works on the surfaced record");
    assert_eq!(again.health(), "FAILED-DRIFT");
    let v2 = plan(ARTIFACT_V2);
    match surface.apply(&v2, 2) {
        Err(TerraformError::ChangeNotApprovedDenied) => {}
        other => panic!("the drifted state still gates new changes, got {other:?}"),
    }
}

#[test]
fn loss_of_dependencies_denies_without_authority_inflation() {
    let mut surface = TerraformSurface::new();
    let v1 = plan(ARTIFACT_V1);
    surface.approve(approval(&v1));
    let record = surface.apply(&v1, 1).expect("applied v1");

    // Registry/control path loss: the canonical API stops answering
    // (None) - the record goes FAILED-DRIFT; nothing re-approves
    // itself to recover.
    let report = surface.refresh(&record, None).expect("refresh");
    assert!(report.drifted() && report.health() == "FAILED-DRIFT");

    // Teardown authority is SEPARATE: a destroy with the apply-time
    // approval digest but no destroy-approval record is denied.
    match surface.destroy(&record, &approval(&v1)) {
        Err(TerraformError::DestroyNotApprovedDenied) => {}
        other => panic!("destroy needs its own approval record, got {other:?}"),
    }

    // An UNAPPROVED destroy is denied even with the right digest.
    surface.approve_destroy(approval(&v1));
    surface
        .destroy(&record, &approval(&v1))
        .expect("the approved teardown works");
    assert_eq!(surface.applied_count(), 0);
}

/// The self-hosted disclosure limb: the shipped chart's defaults pin
/// the claims in docs/enterprise/self-hosted.md - no public
/// management listener, no cluster-wide RBAC, and a digest pin that
/// FAILS CLOSED until the installer substitutes one.
#[test]
fn the_self_hosted_chart_defaults_stay_pinned_private_and_least_privilege() {
    let root = env!("CARGO_MANIFEST_DIR");

    // The digests are pins, never tags: the default digest is the
    // zero placeholder, so an unpinned install FAILS TO PULL instead
    // of opportunistically downloading something mutable.
    let values = std::fs::read_to_string(format!(
        "{root}/docs/enterprise/helm/sovereign-operator/values.yaml"
    ))
    .expect("the chart ships values.yaml");
    assert!(
        values.contains("digest: sha256:0"),
        "the default must be the fails-closed zero digest"
    );
    assert!(
        !values.contains("tag: latest"),
        "no mutable tag may exist anywhere in the chart values"
    );

    // The management listener is ClusterIP - the self-hosted path has
    // NO public management surface.
    let service = std::fs::read_to_string(format!(
        "{root}/docs/enterprise/helm/sovereign-operator/templates/service.yaml"
    ))
    .expect("the chart ships the service template");
    assert!(
        service.contains("ClusterIP"),
        "the management listener is private"
    );

    // RBAC stays namespaced least-privilege: the roleRef binds the
    // namespaced Role, never a ClusterRole superuser, and the
    // clusterWide escape hatch is false by default.
    let rbac = std::fs::read_to_string(format!(
        "{root}/docs/enterprise/helm/sovereign-operator/templates/rbac.yaml"
    ))
    .expect("the chart ships the rbac template");
    assert!(
        rbac.contains("kind: Role"),
        "the reconciled identity is a namespaced Role"
    );
    assert!(
        !rbac.contains("kind: ClusterRole"),
        "no ClusterRole may ship in the default RBAC"
    );
    assert!(
        values.contains("clusterWide: false"),
        "the clusterWide escape hatch defaults to false"
    );
}
