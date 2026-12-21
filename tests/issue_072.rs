#![forbid(unsafe_code)]
//! Acceptance tests for issue #72 / work item 072: the
//! SovereignDeployment Kubernetes Operator — immutable desired state
//! reconciled through explicit approvals; a malicious CRD, status or
//! namespace binding cannot widen a grant or escalate operator RBAC.

use sovereign::operator::{ControllerScope, DeploymentSpec, OperatorController, OperatorError};

fn spec(generation: u64) -> DeploymentSpec {
    spec_in(generation, "payments", "sovereign-workloads")
}

fn spec_in(generation: u64, workload: &str, namespace: &str) -> DeploymentSpec {
    DeploymentSpec::state(
        namespace,
        workload,
        "sha256:3a1f00c2a5b32249abd43ad2bb2b77a1c9054b1d5d0e2a41b7f8ee7cbbdb0e11",
        "policy-digest-payments-1",
        2,
        generation,
    )
    .expect("spec")
}

fn controller() -> OperatorController {
    OperatorController::new(
        ControllerScope::new("sovereign-workloads").expect("scope"),
        "sovereign-operator-7f9c",
    )
    .expect("controller")
}

// ---------------------------------------------------------------------------
// Reconciliation: propose → independent approval → canonical admission
// → Ready (and nothing else claims Ready).
// ---------------------------------------------------------------------------

#[test]
fn reconciliation_requires_the_independent_approval_then_respects_the_admission() {
    let mut controller = controller();
    let spec = spec(1);
    // Unapproved: the honest NotReady (AwaitingApproval) — the operator
    // does NOT gate on itself, but it also never Ready-s without the
    // canonical admission.
    let record = controller.reconcile(&spec, None).expect("recorded");
    assert!(!record.ready());
    assert_eq!(record.reason(), "AwaitingApproval");
    assert_eq!(record.controller(), "sovereign-operator-7f9c");
    // Even with canonical admission reported, an unapproved spec never
    // reads Ready through this controller.
    let record = controller
        .reconcile(&spec, Some(spec.spec_digest()))
        .expect("recorded");
    assert!(!record.ready(), "unapproved + ready-claim = not ready");
    assert_eq!(record.reason(), "AwaitingApproval");
    // The INDEPENDENT approval covers (namespace, digest).
    controller.record_approval(spec.namespace(), spec.spec_digest());
    // Ready only when the canonical admission carries the approved
    // digest.
    let record = controller
        .reconcile(&spec, Some(spec.spec_digest()))
        .expect("recorded");
    assert!(record.ready());
    assert_eq!(record.reason(), "Ready");
    assert_eq!(controller.admitted_count(), 1);
    // A canonical admission of a DIFFERENT digest (drift) is the
    // honest mismatch.
    let record = controller
        .reconcile(
            &spec,
            Some("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        )
        .expect("recorded");
    assert!(!record.ready());
    assert_eq!(record.reason(), "ApprovalMismatch");
}

// ---------------------------------------------------------------------------
// CRD mutation: a changed spec is a new digest (no silent widening).
// ---------------------------------------------------------------------------

#[test]
fn a_mutated_spec_never_inherits_the_old_approval() {
    let mut controller = controller();
    let approved = spec(1);
    controller.record_approval(approved.namespace(), approved.spec_digest());
    controller
        .reconcile(&approved, Some(approved.spec_digest()))
        .expect("the approved generation");
    // A control-plane edit WIDENS the replica bound: same namespace,
    // same workload, different digest — the old approval does not
    // cover it.
    let widened = DeploymentSpec::state(
        "sovereign-workloads",
        "payments",
        "sha256:3a1f00c2a5b32249abd43ad2bb2b77a1c9054b1d5d0e2a41b7f8ee7cbbdb0e11",
        "policy-digest-payments-1",
        64,
        1,
    )
    .expect("widened spec");
    assert_ne!(widened.spec_digest(), approved.spec_digest());
    let record = controller.reconcile(&widened, None).expect("recorded");
    assert!(!record.ready());
    assert_eq!(record.reason(), "AwaitingApproval");
    assert_eq!(
        controller.admitted_count(),
        1,
        "the widening never admitted"
    );
    // A generation bump with ANY changed content is likewise a fresh
    // digest (the generation number is part of the digest).
    let next_generation = spec(2);
    assert_ne!(next_generation.spec_digest(), approved.spec_digest());
    let record = controller
        .reconcile(&next_generation, None)
        .expect("recorded");
    assert_eq!(record.reason(), "AwaitingApproval");
}

// ---------------------------------------------------------------------------
// Status forgery and stale generations refuse.
// ---------------------------------------------------------------------------

#[test]
fn status_forgery_and_stale_generations_refuse() {
    let mut controller = controller();
    let current = spec(2);
    controller.record_approval(current.namespace(), current.spec_digest());
    let record = controller
        .reconcile(&current, Some(current.spec_digest()))
        .expect("recorded");
    // A status written by a DIFFERENT controller identity refuses:
    // the rogue controller reconciles its own record and tries to
    // publish it through THIS controller — the identity mismatch is
    // the forgery (private fields mean a fabricated record cannot even
    // be constructed).
    let mut rogue = OperatorController::new(
        ControllerScope::new("sovereign-workloads").expect("scope"),
        "rogue-operator",
    )
    .expect("rogue controller");
    let rogue_record = rogue
        .reconcile(&current, Some(current.spec_digest()))
        .expect("rogue record");
    assert_eq!(rogue_record.controller(), "rogue-operator");
    assert_eq!(
        controller.publish_status(&rogue_record),
        Err(OperatorError::ForgedStatusRefused)
    );
    // The legitimate record passes.
    controller
        .publish_status(&record)
        .expect("the real status publishes");
    // A status for a SUPERSEDED generation (older than the accepted
    // current generation of the same workload) is stale.
    let old = spec(1);
    assert_eq!(
        controller.check_generation(&current, old.generation()),
        Err(OperatorError::StaleGenerationDenied)
    );
    // The current generation's status is not stale.
    controller
        .check_generation(&current, current.generation())
        .expect("current generation");
    // A FIRST-generation workload has nothing to supersede.
    let first = spec(1);
    controller
        .check_generation(&first, 1)
        .expect("generation 1 is the current");
}

// ---------------------------------------------------------------------------
// Namespace scope at the boundary: RBAC cannot be escalated.
// ---------------------------------------------------------------------------

#[test]
fn namespace_scope_and_escalation_refuse() {
    let mut controller = controller();
    // A spec in ANOTHER namespace lands outside the Role scope —
    // refused before ANY approval analysis (a cross-namespace grant
    // cannot ride an in-scope approval).
    let other_namespace = spec_in(1, "payments", "kube-system");
    assert_eq!(
        controller.reconcile(&other_namespace, Some(other_namespace.spec_digest())),
        Err(OperatorError::NamespaceScopeDenied)
    );
    // An approval recorded for the OTHER namespace never funds an
    // in-scope spec with the same digest shape.
    let in_scope = spec(1);
    controller.record_approval("kube-system", in_scope.spec_digest());
    let record = controller.reconcile(&in_scope, None).expect("recorded");
    assert!(!record.ready());
    assert_eq!(record.reason(), "AwaitingApproval");
    // A wildcard scope refuses at construction.
    assert!(ControllerScope::new("*").is_err());
    assert!(ControllerScope::new("sovereign-*").is_err());
    assert!(ControllerScope::new("").is_err());
    // The controller identity is bounded too.
    assert!(
        OperatorController::new(
            ControllerScope::new("sovereign-workloads").expect("scope"),
            "",
        )
        .is_err()
    );
}

#[test]
fn malformed_specs_refuse() {
    // Zero replicas, empty names, control characters.
    for case in [0u32, 0] {
        let _ = case;
    }
    assert!(
        DeploymentSpec::state(
            "sovereign-workloads",
            "payments",
            "sha256:3a1f00c2a5b32249abd43ad2bb2b77a1c9054b1d5d0e2a41b7f8ee7cbbdb0e11",
            "policy-digest-payments-1",
            0,
            1,
        )
        .is_err()
    );
    assert!(
        DeploymentSpec::state(
            "",
            "payments",
            "sha256:3a1f00c2a5b32249abd43ad2bb2b77a1c9054b1d5d0e2a41b7f8ee7cbbdb0e11",
            "policy",
            1,
            1,
        )
        .is_err()
    );
    assert!(
        DeploymentSpec::state(
            "sovereign-workloads",
            "payments",
            "sha256:3a1f00c2a5b32249abd43ad2bb2b77a1c9054b1d5d0e2a41b7f8ee7cbbdb0e11",
            "policy",
            1,
            0,
        )
        .is_err()
    );
    assert!(
        DeploymentSpec::state(
            "ns\r",
            "payments",
            "sha256:3a1f00c2a5b32249abd43ad2bb2b77a1c9054b1d5d0e2a41b7f8ee7cbbdb0e11",
            "policy",
            1,
            1,
        )
        .is_err()
    );
    // The status line is honest and single-line (bounded printable).
    let mut controller = controller();
    let first = spec(1);
    let record = controller.reconcile(&first, None).expect("recorded");
    let status = record.status_line();
    assert!(status.contains("controller: sovereign-operator-7f9c"));
    assert!(status.contains("reason: AwaitingApproval"));
    // Every LINE stays bounded printable (no line can be forged to
    // escape the record shape).
    for line in status.lines() {
        assert!(
            line.bytes().all(|byte| (0x20..=0x7e).contains(&byte)),
            "status line must be bounded printable: {line:?}"
        );
    }
}
