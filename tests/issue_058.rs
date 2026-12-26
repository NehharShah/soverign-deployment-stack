#![forbid(unsafe_code)]
//! Acceptance tests for issue #58: single-node deploy of independently
//! approved grants — the node re-derives identity, ceiling and budget
//! from its OWN approval records; unapproved grants, provider-mapping
//! switches, over-ceiling replica counts, replays and mutable tags all
//! deny.

use sovereign::deploy::{DeployError, DeploySubmission, NodeDeployGate};
use sovereign::grant::{GrantRequest, GrantRequestInput};
use sovereign::oci::Digest;

const IDENTITY: &str = "eeddf1ceff6e6d41bba27de88f777ea49f37b2585cf67d95e5fd80f8b0888d94";
const ARTIFACT: &str = "sha256:3a1f00c2a5b32249abd43ad2bb2b77a1c9054b1d5d0e2a41b7f8ee7cbbdb0e11";
const OTHER: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
const NODE: &str = "node-1";
const OTHER_NODE: &str = "node-2";

fn request(node: &str, replica_ceiling: u32, budget_total: u64) -> GrantRequest {
    GrantRequest::new(GrantRequestInput {
        principal: "workload-a",
        identity_digest: IDENTITY,
        artifact_digest: ARTIFACT,
        policy_digest: "policy-sha256",
        schema_digest: "schema-sha256",
        adapter: "adapter-1.2.3",
        provider_account: "provider://account-a",
        credential_reference: "vault://secrets/payments",
        node,
        replica_ceiling,
        budget_total,
    })
    .expect("request")
}

fn submission(grant_id: u64, nonce: &str, replicas: u32) -> DeploySubmission {
    submission_for(
        ARTIFACT,
        NODE,
        "provider://account-a",
        grant_id,
        nonce,
        replicas,
    )
}

#[allow(clippy::too_many_arguments)]
fn submission_principal(
    principal: &str,
    artifact: &str,
    node: &str,
    provider: &str,
    grant_id: u64,
    nonce: &str,
    replicas: u32,
) -> DeploySubmission {
    DeploySubmission::submit(
        grant_id,
        principal,
        IDENTITY,
        artifact,
        "policy-sha256",
        "schema-sha256",
        "adapter-1.2.3",
        provider,
        "vault://secrets/payments",
        node,
        replicas,
        sovereign::grant::OperationToken::new(nonce).expect("token"),
    )
    .expect("submission")
}

fn submission_for(
    artifact: &str,
    node: &str,
    provider: &str,
    grant_id: u64,
    nonce: &str,
    replicas: u32,
) -> DeploySubmission {
    DeploySubmission::submit(
        grant_id,
        "workload-a",
        IDENTITY,
        artifact,
        "policy-sha256",
        "schema-sha256",
        "adapter-1.2.3",
        provider,
        "vault://secrets/payments",
        node,
        replicas,
        sovereign::grant::OperationToken::new(nonce).expect("token"),
    )
    .expect("submission")
}

// ---------------------------------------------------------------------------
// The happy path: digest-bound approved configuration, admitted against
// the node's own approval.
// ---------------------------------------------------------------------------

#[test]
fn approved_configuration_deploys_and_the_node_enforces_ceiling_and_budget() {
    let mut gate = NodeDeployGate::new(NODE).expect("gate");
    let grant = gate.approve(request(NODE, 2, 100));
    let submission = submission(grant.grant_id(), "nonce-1", 2);
    let admitted = gate.admit(submission.clone()).expect("admission");
    assert_eq!(admitted.grant_id(), grant.grant_id());
    assert_eq!(admitted.epoch(), grant.epoch());
    assert_eq!(admitted.artifact().digest_string(), ARTIFACT);
    assert_eq!(admitted.requested_replicas(), 2);
    assert_eq!(admitted.nonce(), "nonce-1");
    assert_eq!(
        admitted.coverage(),
        "identity-ceiling-budget-verified-against-approval-runtime-isolation-not-claimed"
    );
    // The submission digest is canonical: re-submitting the identical
    // configuration (same nonce — part of the presented tuple) yields
    // the same digest; any change moves it.
    assert_eq!(admitted.submission_digest(), submission.submission_digest());
    let again = submission_for(
        ARTIFACT,
        NODE,
        "provider://account-a",
        grant.grant_id(),
        "nonce-2",
        2,
    );
    assert_ne!(again.nonce().as_str(), "nonce-1");
    assert_ne!(again.submission_digest(), admitted.submission_digest());
    let identical = submission_for(
        ARTIFACT,
        NODE,
        "provider://account-a",
        grant.grant_id(),
        "nonce-1",
        2,
    );
    assert_eq!(identical.submission_digest(), admitted.submission_digest());
    // The record lines are honest: the replica count is LABELED
    // requested, and the ledger line states the real reservation (the
    // record and the accounting are the same fact).
    let lines = admitted.record_lines();
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("replicas-requested: 2 (ceiling-predicate verified"))
    );
    assert!(lines.iter().any(|line| line.starts_with("artifact: ")));
    assert!(lines.iter().any(|line| line.starts_with("coverage: ")));
    // The reservation matches the grant math exactly: budget 100 over
    // ceiling 2 = 50 per instance binding.
    let snapshot = gate.grant(grant.grant_id()).expect("snapshot");
    assert_eq!(admitted.ledger_reservation(), snapshot.budget_reserved());
    assert_eq!(admitted.ledger_reservation(), 50);
    // Budget enforcement: the approved durable budget answers the
    // admission reservation through the registry, not the submission.
    assert_eq!(gate.admitted_count(), 1);
    // Live binding: one grant funds one workload's one replica. The
    // control plane re-admitting the same principal (even with a fresh
    // nonce) is a clone attempt against the ceiling: denied.
    let other = GrantRequest::new(GrantRequestInput {
        principal: "workload-b",
        identity_digest: IDENTITY,
        artifact_digest: ARTIFACT,
        policy_digest: "policy-sha256",
        schema_digest: "schema-sha256",
        adapter: "adapter-1.2.3",
        provider_account: "provider://account-a",
        credential_reference: "vault://secrets/payments",
        node: NODE,
        replica_ceiling: 2,
        budget_total: 100,
    })
    .expect("request");
    let grant_b = gate.approve(other);
    gate.admit(submission_principal(
        "workload-b",
        ARTIFACT,
        NODE,
        "provider://account-a",
        grant_b.grant_id(),
        "nonce-b1",
        1,
    ))
    .expect("admission b1");
    assert_eq!(
        gate.admit(submission_principal(
            "workload-b",
            ARTIFACT,
            NODE,
            "provider://account-a",
            grant_b.grant_id(),
            "nonce-b2",
            1,
        )),
        Err(DeployError::ReplicaCeilingExhausted),
    );
    assert_eq!(gate.admitted_count(), 2);
}

// ---------------------------------------------------------------------------
// The denials the acceptance names.
// ---------------------------------------------------------------------------

#[test]
fn unapproved_grant_denied() {
    let mut gate = NodeDeployGate::new(NODE).expect("gate");
    // No approval records at all: whatever the control plane presents.
    let submission = submission(42, "nonce-42", 1);
    assert_eq!(gate.admit(submission), Err(DeployError::UnapprovedGrant));
    assert_eq!(gate.admitted_count(), 0);
    // A grant approved on ANOTHER node's gate is not approved here.
    let mut other_gate = NodeDeployGate::new(OTHER_NODE).expect("other gate");
    let foreign_grant = other_gate.approve(request(OTHER_NODE, 2, 100));
    let mut gate = NodeDeployGate::new(NODE).expect("gate");
    let submission = submission_for(
        ARTIFACT,
        NODE,
        "provider://account-a",
        foreign_grant.grant_id(),
        "nonce-foreign",
        1,
    );
    assert_eq!(gate.admit(submission), Err(DeployError::UnapprovedGrant));
    // And a submission targeting a node the grant was not approved for.
    let grant = gate.approve(request(NODE, 2, 100));
    assert_eq!(
        gate.admit(submission_for(
            ARTIFACT,
            OTHER_NODE,
            "provider://account-a",
            grant.grant_id(),
            "nonce-wrongnode",
            1,
        )),
        Err(DeployError::WrongNode),
    );
}

#[test]
fn provider_mapping_switch_denied_after_approval() {
    let mut gate = NodeDeployGate::new(NODE).expect("gate");
    let grant = gate.approve(request(NODE, 2, 100));
    // The control plane swaps the provider account after approval.
    assert_eq!(
        gate.admit(submission_for(
            ARTIFACT,
            NODE,
            "provider://account-evil",
            grant.grant_id(),
            "nonce-evil",
            1,
        )),
        Err(DeployError::ProviderMappingMismatch),
    );
    assert_eq!(gate.admitted_count(), 0, "the switch never admitted");
}

#[test]
fn over_ceiling_replica_count_denied() {
    let mut gate = NodeDeployGate::new(NODE).expect("gate");
    let grant = gate.approve(request(NODE, 2, 100));
    // Three replicas against a ceiling of two: refused before any
    // accounting.
    assert_eq!(
        gate.admit(submission(grant.grant_id(), "nonce-over", 3)),
        Err(DeployError::ReplicaOverCeiling),
    );
    // Zero replicas refuse at construction.
    assert_eq!(
        DeploySubmission::submit(
            grant.grant_id(),
            "workload-a",
            IDENTITY,
            ARTIFACT,
            "policy-sha256",
            "schema-sha256",
            "adapter-1.2.3",
            "provider://account-a",
            "vault://secrets/payments",
            NODE,
            0,
            sovereign::grant::OperationToken::new("nonce-zero").expect("token"),
        ),
        Err(DeployError::MalformedSubmission),
    );
    assert_eq!(gate.admitted_count(), 0);
    // The admission reservation is charged against the grant's durable
    // budget (the registry's accounting, not the submission's): the
    // reservation is visible on the grant snapshot, and the budget
    // exhaustion path itself is the grant ledger's named class, covered
    // exhaustively by the issue #48 suite.
    let mut gate = NodeDeployGate::new(NODE).expect("gate");
    let grant = gate.approve(request(NODE, 2, 100));
    gate.admit(submission(grant.grant_id(), "nonce-fit", 2))
        .expect("the fitting admission");
    let snapshot = gate.grant(grant.grant_id()).expect("snapshot");
    assert!(
        snapshot.budget_reserved() > 0,
        "the admission reserved budget"
    );
    assert!(snapshot.budget_reserved() <= snapshot.budget_total());
}

#[test]
fn replay_denied_across_renewals_and_epochs() {
    let mut gate = NodeDeployGate::new(NODE).expect("gate");
    let grant = gate.approve(request(NODE, 2, 100));
    let first = submission(grant.grant_id(), "nonce-replay", 1);
    gate.admit(first.clone()).expect("first admission");
    // The identical submission (same nonce) is a replay: denied.
    assert_eq!(gate.admit(first.clone()), Err(DeployError::ReplayDenied));
    assert_eq!(gate.admitted_count(), 1, "the replay never re-admitted");
    // The replay set survives a renewal (a fresh budget epoch): the
    // same nonce still denies.
    gate.renew(grant.grant_id(), 100).expect("renewal");
    assert_eq!(gate.admit(first), Err(DeployError::ReplayDenied));
    // A distinct nonce admits against the renewed epoch.
    gate.admit(submission(grant.grant_id(), "nonce-fresh", 1))
        .expect("distinct nonce");
}

#[test]
fn mutable_tags_are_structurally_inexpressible() {
    let mut gate = NodeDeployGate::new(NODE).expect("gate");
    let grant = gate.approve(request(NODE, 2, 100));
    // A `name:tag` reference (a scheme separator that is not the digest
    // algorithm) refuses in the mutable-tag class at submission time.
    assert_eq!(
        DeploySubmission::submit(
            grant.grant_id(),
            "workload-a",
            IDENTITY,
            "registry/acme/payments:v1",
            "policy-sha256",
            "schema-sha256",
            "adapter-1.2.3",
            "provider://account-a",
            "vault://secrets/payments",
            NODE,
            1,
            sovereign::grant::OperationToken::new("nonce-tag").expect("token"),
        ),
        Err(DeployError::MutableTagRefused),
    );
    // A totally malformed artifact reference (bare string, no scheme,
    // or digest content that is not 64 hex) is a malformed submission,
    // not a mutable tag (the named-class distinction the fresh review
    // asked for).
    for artifact in ["latest", "", "sha256:nothex"] {
        assert!(
            DeploySubmission::submit(
                grant.grant_id(),
                "workload-a",
                IDENTITY,
                artifact,
                "policy-sha256",
                "schema-sha256",
                "adapter-1.2.3",
                "provider://account-a",
                "vault://secrets/payments",
                NODE,
                1,
                sovereign::grant::OperationToken::new("nonce-bad").expect("token"),
            )
            .is_err(),
            "artifact {artifact:?} must refuse"
        );
    }
    assert_eq!(
        DeploySubmission::submit(
            grant.grant_id(),
            "workload-a",
            IDENTITY,
            "",
            "policy-sha256",
            "schema-sha256",
            "adapter-1.2.3",
            "provider://account-a",
            "vault://secrets/payments",
            NODE,
            1,
            sovereign::grant::OperationToken::new("nonce-empty").expect("token"),
        ),
        Err(DeployError::MalformedSubmission),
    );
    // An invalid renewal presentation surfaces as a malformed
    // submission, never a masquerading tuple mismatch.
    assert_eq!(
        gate.renew(grant.grant_id(), 0),
        Err(DeployError::MalformedSubmission),
    );
    // A VALID digest that differs from the approved artifact: the
    // digest-bound substitution case.
    assert_eq!(
        gate.admit(submission_for(
            OTHER,
            NODE,
            "provider://account-a",
            grant.grant_id(),
            "nonce-other",
            1,
        )),
        Err(DeployError::DigestMismatch),
    );
    // Nothing admitted through any of it.
    assert_eq!(gate.admitted_count(), 0);
}

// ---------------------------------------------------------------------------
// Revocation is terminal in the deploy flow too.
// ---------------------------------------------------------------------------

#[test]
fn a_denied_attempt_does_not_burn_its_nonce() {
    let mut gate = NodeDeployGate::new(NODE).expect("gate");
    let grant = gate.approve(request(NODE, 2, 100));
    // First: a DENIED attempt (over-ceiling count) — its nonce must
    // remain reusable, because nothing committed under it.
    let denied = submission(grant.grant_id(), "nonce-rollback", 3);
    assert_eq!(gate.admit(denied), Err(DeployError::ReplicaOverCeiling));
    assert_eq!(gate.admitted_count(), 0);
    // Then: the SAME nonce presenting a valid one-replica submission
    // admits — no phantom burn from the failed attempt.
    gate.admit(submission(grant.grant_id(), "nonce-rollback", 1))
        .expect("the nonce survived the denial");
    assert_eq!(gate.admitted_count(), 1);
    // And once committed, the nonce is finished — for every future
    // content.
    assert_eq!(
        gate.admit(submission(grant.grant_id(), "nonce-rollback", 1)),
        Err(DeployError::ReplayDenied)
    );
}

#[test]
fn revoked_grants_deny_the_deploy() {
    let mut gate = NodeDeployGate::new(NODE).expect("gate");
    let grant = gate.approve(request(NODE, 2, 100));
    gate.admit(submission(grant.grant_id(), "nonce-live", 1))
        .expect("first admission");
    gate.revoke(grant.grant_id()).expect("revocation");
    // Revoked: a fresh nonce denies with the named class.
    assert_eq!(
        gate.admit(submission(grant.grant_id(), "nonce-after", 1)),
        Err(DeployError::GrantRevoked),
    );
    assert_eq!(gate.admitted_count(), 1, "revocation admits nothing");
}

// ---------------------------------------------------------------------------
// Structural strictness of the envelope.
// ---------------------------------------------------------------------------

#[test]
fn malformed_submissions_refuse() {
    let mut gate = NodeDeployGate::new(NODE).expect("gate");
    let grant = gate.approve(request(NODE, 2, 100));
    // Control characters in a presented field.
    for field in ["workload\r-a", "", "x\u{7f}"] {
        assert!(
            DeploySubmission::submit(
                grant.grant_id(),
                field,
                IDENTITY,
                ARTIFACT,
                "policy-sha256",
                "schema-sha256",
                "adapter-1.2.3",
                "provider://account-a",
                "vault://secrets/payments",
                NODE,
                1,
                sovereign::grant::OperationToken::new("nonce-mal").expect("token"),
            )
            .is_err()
        );
    }
    // An unforgeable nonce: empty tokens refuse.
    assert!(sovereign::grant::OperationToken::new("").is_err());
    // A gate for an unnamable node refuses.
    assert_eq!(
        NodeDeployGate::new(""),
        Err(DeployError::MalformedSubmission)
    );
    // The submission digest exists for every valid submission and the
    // artifact accessor is a Digest (mutable tags cannot be one).
    let valid = submission(grant.grant_id(), "nonce-ok", 1);
    assert_eq!(valid.submission_digest().len(), 64);
    assert!(valid.artifact() == &Digest::parse(ARTIFACT).expect("digest"));
}
