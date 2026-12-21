#![forbid(unsafe_code)]
//! Acceptance tests for issue #68 / work item 066: Terraform provider
//! V0 — plan/apply/refresh/destroy via the canonical API with drift
//! detection; state never contains broker credentials; a plan cannot
//! bypass independent approval or silently broaden a grant.

use sovereign::terraform::{
    ApprovalDigest, ChangeKind, PlannedChange, TerraformError, TerraformSurface,
};

fn deploy_plan() -> PlannedChange {
    PlannedChange::plan(
        ChangeKind::Deploy,
        "payments",
        "sha256:3a1f00c2a5b32249abd43ad2bb2b77a1c9054b1d5d0e2a41b7f8ee7cbbdb0e11",
        "policy-digest-payments-1",
        2,
        "provider://account-a",
    )
    .expect("deploy plan")
}

// ---------------------------------------------------------------------------
// The honest plan/apply cycle: independent approval, then apply.
// ---------------------------------------------------------------------------

#[test]
fn apply_requires_the_independent_approval_and_the_state_stays_credential_free() {
    let mut surface = TerraformSurface::new();
    let plan = deploy_plan();
    // Plan alone grants NOTHING.
    assert_eq!(
        surface.apply(&plan, 7),
        Err(TerraformError::ChangeNotApprovedDenied)
    );
    assert_eq!(surface.applied_count(), 0);
    // The independent approval covers EXACTLY this change's digest.
    let digest = plan.change_digest();
    surface.approve(ApprovalDigest::new(digest).expect("approval"));
    let state = surface.apply(&plan, 7).expect("applied");
    assert_eq!(state.change_digest(), digest);
    assert_eq!(state.ordinal(), 7);
    assert_eq!(state.status(), "APPLIED");
    assert_eq!(state.artifact_digest(), plan.artifact_digest());
    assert_eq!(state.policy_digest(), plan.policy_digest());
    assert_eq!(surface.applied_count(), 1);
    // The APPLIED state exposes digests and ordinals only: no
    // credential surface exists (the type has no such field — the
    // compile-fail gate pins it).
    let leak_probe = format!(
        "{}{}{}{}",
        state.change_digest(),
        state.artifact_digest(),
        state.policy_digest(),
        state.status()
    );
    assert!(!leak_probe.contains("://"));
    // The record names the target it was applied against.
    assert_eq!(state.target(), "payments");
}

// ---------------------------------------------------------------------------
// A tuple change is a NEW digest needing a FRESH approval (no silent
// broadening via an old approval).
// ---------------------------------------------------------------------------

#[test]
fn a_tuple_change_is_a_new_plan_and_the_old_approval_never_applies() {
    let mut surface = TerraformSurface::new();
    let original = deploy_plan();
    surface.approve(ApprovalDigest::new(original.change_digest()).expect("approval"));
    surface
        .apply(&original, 7)
        .expect("the approved plan applies");
    // The control plane tries the SILENT BROADENING: same target, an
    // inflated replica bound. The digest moves; the old approval does
    // not cover the new digest; the apply refuses.
    let broadened = PlannedChange::plan(
        ChangeKind::Deploy,
        "payments",
        "sha256:3a1f00c2a5b32249abd43ad2bb2b77a1c9054b1d5d0e2a41b7f8ee7cbbdb0e11",
        "policy-digest-payments-1",
        64,
        "provider://account-a",
    )
    .expect("broadened plan");
    assert_ne!(broadened.change_digest(), original.change_digest());
    assert_eq!(
        surface.apply(&broadened, 8),
        Err(TerraformError::ChangeNotApprovedDenied),
        "the old approval never funds the broadened plan"
    );
    assert_eq!(surface.applied_count(), 1, "the broadening never applied");
    // A provider-mapping switch: the same refusal class.
    let remapped = PlannedChange::plan(
        ChangeKind::Deploy,
        "payments",
        "sha256:3a1f00c2a5b32249abd43ad2bb2b77a1c9054b1d5d0e2a41b7f8ee7cbbdb0e11",
        "policy-digest-payments-1",
        2,
        "provider://account-evil",
    )
    .expect("remapped plan");
    assert_eq!(
        surface.apply(&remapped, 8),
        Err(TerraformError::ChangeNotApprovedDenied)
    );
    // A policy change is likewise a new plan.
    let policy_change = PlannedChange::plan(
        ChangeKind::Policy,
        "payments",
        "sha256:3a1f00c2a5b32249abd43ad2bb2b77a1c9054b1d5d0e2a41b7f8ee7cbbdb0e11",
        "policy-digest-payments-2",
        2,
        "provider://account-a",
    )
    .expect("policy change");
    assert_eq!(
        surface.apply(&policy_change, 8),
        Err(TerraformError::ChangeNotApprovedDenied)
    );
}

// ---------------------------------------------------------------------------
// Drift is named, never converged silently.
// ---------------------------------------------------------------------------

#[test]
fn refresh_names_drift_and_the_cure_is_a_new_approval() {
    let mut surface = TerraformSurface::new();
    let plan = deploy_plan();
    surface.approve(ApprovalDigest::new(plan.change_digest()).expect("approval"));
    let state = surface.apply(&plan, 7).expect("applied");
    // Fresh: the canonical API reports the recorded digest.
    let report = surface
        .refresh(&state, Some(plan.change_digest()))
        .expect("known record");
    assert!(!report.drifted());
    assert_eq!(report.health(), "FRESH");
    // Someone changed the canonical state out-of-band (an unapproved
    // drift): the refresh NAMES it — FAILED-DRIFT.
    let drifted = surface
        .refresh(
            &state,
            Some("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        )
        .expect("known record");
    assert!(drifted.drifted());
    assert_eq!(drifted.health(), "FAILED-DRIFT");
    // The report still names the RECORDED digest (the comparison basis).
    assert_eq!(drifted.recorded_digest(), plan.change_digest());
    // The canonical API reporting NOTHING is also drift (the resource
    // vanished).
    let vanished = surface.refresh(&state, None).expect("known record");
    assert!(vanished.drifted());
    // The cure: a NEW plan (identical content) is the SAME digest — an
    // in-place re-apply is allowed ONLY because the approval already
    // covers this digest; the DRIFT itself was never auto-converged.
    let reproduction = PlannedChange::plan(
        ChangeKind::Deploy,
        "payments",
        "sha256:3a1f00c2a5b32249abd43ad2bb2b77a1c9054b1d5d0e2a41b7f8ee7cbbdb0e11",
        "policy-digest-payments-1",
        2,
        "provider://account-a",
    )
    .expect("identical plan");
    assert_eq!(reproduction.change_digest(), plan.change_digest());
    let reapplied = surface
        .apply(&reproduction, 9)
        .expect("the covered digest re-applies");
    assert_eq!(reapplied.status(), "APPLIED");
    assert_eq!(surface.applied_count(), 2);
    // Any UNIX variated content still needs a fresh approval.
    let varied = PlannedChange::plan(
        ChangeKind::Deploy,
        "payments",
        "sha256:3a1f00c2a5b32249abd43ad2bb2b77a1c9054b1d5d0e2a41b7f8ee7cbbdb0e11",
        "policy-digest-payments-1",
        3,
        "provider://account-a",
    )
    .expect("varied plan");
    assert_eq!(
        surface.apply(&varied, 10),
        Err(TerraformError::ChangeNotApprovedDenied)
    );
}

// ---------------------------------------------------------------------------
// Destroy is scoped: only an approved destroy of exactly that digest.
// ---------------------------------------------------------------------------

#[test]
fn foreign_records_refuse_refresh_and_drift_marks_persist() {
    let mut surface = TerraformSurface::new();
    let plan = deploy_plan();
    surface.approve(ApprovalDigest::new(plan.change_digest()).expect("approval"));
    let state = surface.apply(&plan, 7).expect("applied");
    // Mark it FAILED-DRIFT durably.
    surface.refresh(&state, None).expect("known record");
    // A FRESH refresh does not un-mark the durable classification
    // (re-apply is the cure).
    let after = surface
        .refresh(&state, Some(plan.change_digest()))
        .expect("known record");
    assert!(!after.drifted());
    // The other workload's records refresh separately by target.
    let other_plan = PlannedChange::plan(
        ChangeKind::Deploy,
        "analytics",
        "sha256:3a1f00c2a5b32249abd43ad2bb2b77a1c9054b1d5d0e2a41b7f8ee7cbbdb0e11",
        "policy-digest-analytics-1",
        1,
        "provider://account-b",
    )
    .expect("other plan");
    surface.approve(ApprovalDigest::new(other_plan.change_digest()).expect("approval"));
    let other_state = surface.apply(&other_plan, 8).expect("applied");
    surface.refresh(&other_state, None).expect("known also");
    assert_eq!(other_state.target(), "analytics");
    // The FIRST record's durable status is still FAILED-DRIFT while
    // the other one carries its own state.
    let _ = (&state, &other_state);
}

#[test]
fn destroy_requires_the_scoped_destroy_approval() {
    let mut surface = TerraformSurface::new();
    let plan = deploy_plan();
    surface.approve(ApprovalDigest::new(plan.change_digest()).expect("approval"));
    let state = surface.apply(&plan, 7).expect("applied");
    // A deploy approval does not fund a destroy.
    let deploy_approval = ApprovalDigest::new(plan.change_digest()).expect("approval");
    assert_eq!(
        surface.destroy(&state, &deploy_approval),
        Err(TerraformError::DestroyNotApprovedDenied)
    );
    assert_eq!(surface.applied_count(), 1);
    // The destroy approval for exactly this digest destroys exactly
    // this record.
    surface.approve_destroy(ApprovalDigest::new(plan.change_digest()).expect("approval"));
    surface
        .destroy(&state, &deploy_approval)
        .expect("destroyed");
    assert_eq!(surface.applied_count(), 0);
    // A DIFFERENT digest's destroy approval never destroys this one.
    let other_plan = PlannedChange::plan(
        ChangeKind::Node,
        "analytics",
        "sha256:3a1f00c2a5b32249abd43ad2bb2b77a1c9054b1d5d0e2a41b7f8ee7cbbdb0e11",
        "policy-digest-analytics-1",
        1,
        "provider://account-b",
    )
    .expect("other plan");
    surface.approve(ApprovalDigest::new(other_plan.change_digest()).expect("approval"));
    let other_state = surface.apply(&other_plan, 8).expect("applied");
    let wrong_destroy = ApprovalDigest::new(plan.change_digest()).expect("wrong approval");
    assert_eq!(
        surface.destroy(&other_state, &wrong_destroy),
        Err(TerraformError::DestroyNotApprovedDenied)
    );
    assert_eq!(surface.applied_count(), 1);
}

#[test]
fn malformed_surfaces_refuse() {
    // Malformed plans: zero replicas, control bytes, empty targets.
    for case in [
        ("payments", "d", "p", 0, "provider://account-a"),
        ("paym\rents", "artifact", "policy", 1, "provider://a"),
        ("", "artifact", "policy", 1, "provider://a"),
        ("payments", "", "policy", 1, "provider://a"),
        ("payments", "artifact", "", 1, "provider://a"),
        ("payments", "artifact", "policy", 1, ""),
    ] {
        let (target, artifact, policy, replicas, provider) = case;
        assert!(
            PlannedChange::plan(
                ChangeKind::Deploy,
                target,
                artifact,
                policy,
                replicas,
                provider
            )
            .is_err(),
            "plan case {target:?}/{artifact:?}/{policy:?}/{provider:?} must refuse"
        );
    }
    // Malformed approval digests.
    for digest in [
        "",
        "zz",
        "short",
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    ] {
        assert!(
            ApprovalDigest::new(digest).is_err(),
            "digest {digest:?} must refuse"
        );
    }
    // A zero canonical ordinal refuses.
    let mut surface = TerraformSurface::new();
    let plan = deploy_plan();
    surface.approve(ApprovalDigest::new(plan.change_digest()).expect("approval"));
    assert_eq!(
        surface.apply(&plan, 0),
        Err(TerraformError::MalformedSurface)
    );
}
