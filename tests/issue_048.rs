#![forbid(unsafe_code)]
//! Acceptance tests for issue #48: revocation and durable grant-budget
//! semantics — linearized admission with reservations, idempotent
//! retries, leases with fail-closed expiry, in-flight committed effects
//! counted without double-counting, and stale-epoch / revoked /
//! cross-node (V0) presentations denied.

use sovereign::grant::{
    BindingPresentation, DeploymentGrant, GrantError, GrantRegistry, GrantRequest,
    GrantRequestInput, OperationToken, ReservationInput, SpendOutcome,
};

const IDENTITY: &str = "eeddf1ceff6e6d41bba27de88f777ea49f37b2585cf67d95e5fd80f8b0888d94";
const ARTIFACT: &str = "artifact-sha256";
const POLICY: &str = "policy-sha256";
const SCHEMA: &str = "schema-sha256";
const ADAPTER: &str = "adapter-1.2.3";
const ACCOUNT: &str = "provider://account-a";
const CREDENTIAL: &str = "vault://secrets/payments";
const NODE: &str = "node-1";

fn request(principal: &str, budget: u64) -> GrantRequest {
    GrantRequest::new(GrantRequestInput {
        principal,
        identity_digest: IDENTITY,
        artifact_digest: ARTIFACT,
        policy_digest: POLICY,
        schema_digest: SCHEMA,
        adapter: ADAPTER,
        provider_account: ACCOUNT,
        credential_reference: CREDENTIAL,
        node: NODE,
        replica_ceiling: 2,
        budget_total: budget,
    })
    .expect("valid request")
}

fn registry_with(budget: u64) -> (GrantRegistry, u64) {
    let mut registry = GrantRegistry::new();
    let grant = registry.approve(request("workload-a", budget));
    (registry, grant.grant_id())
}

fn token(value: &str) -> OperationToken {
    OperationToken::new(value).expect("valid token")
}

// ---------------------------------------------------------------------------
// Linearized reservation + idempotent retry: no double-count.
// ---------------------------------------------------------------------------

#[test]
fn reservation_and_idempotent_retry_count_once() {
    let (mut registry, grant_id) = registry_with(100);
    let grant_epoch = registry.grant(grant_id).unwrap().epoch();
    let first = registry.reserve(
        grant_id,
        &ReservationInput {
            epoch: grant_epoch,
            node: NODE,
            token: &token("op-1"),
            amount: 10,
            now: 0,
            lease_ttl: 50,
        },
    );
    assert!(matches!(first, Ok(SpendOutcome::Reserved)), "for {first:?}");

    let retry = registry.reserve(
        grant_id,
        &ReservationInput {
            epoch: grant_epoch,
            node: NODE,
            token: &token("op-1"),
            amount: 10,
            now: 1,
            lease_ttl: 50,
        },
    );
    assert_eq!(retry, Ok(SpendOutcome::Retry));
    let grant = registry.grant(grant_id).unwrap();
    assert_eq!(grant.budget_reserved(), 10, "retry must not reserve twice");
    assert_eq!(grant.budget_spent(), 0);

    let commit = registry.commit(grant_id, grant_epoch, &token("op-1"), 10);
    assert_eq!(commit, Ok(SpendOutcome::Committed));
    let grant = registry.grant(grant_id).unwrap();
    assert_eq!((grant.budget_reserved(), grant.budget_spent()), (0, 10));

    let again = registry.reserve(
        grant_id,
        &ReservationInput {
            epoch: grant_epoch,
            node: NODE,
            token: &token("op-1"),
            amount: 10,
            now: 11,
            lease_ttl: 50,
        },
    );
    assert_eq!(again, Ok(SpendOutcome::Retry));
    let again_commit = registry.commit(grant_id, grant_epoch, &token("op-1"), 11);
    assert_eq!(again_commit, Ok(SpendOutcome::Retry));
    assert_eq!(registry.grant(grant_id).unwrap().budget_spent(), 10);
}

#[test]
fn concurrent_reservations_share_the_budget_and_exhaustion_fails_closed() {
    let (mut registry, grant_id) = registry_with(30);
    let epoch = registry.grant(grant_id).unwrap().epoch();
    for index in 0..3 {
        let outcome = registry.reserve(
            grant_id,
            &ReservationInput {
                epoch,
                node: NODE,
                token: &token(&format!("op-{index}")),
                amount: 10,
                now: 0,
                lease_ttl: 50,
            },
        );
        assert_eq!(outcome, Ok(SpendOutcome::Reserved), "for op-{index}");
    }

    let overflow = registry.reserve(
        grant_id,
        &ReservationInput {
            epoch,
            node: NODE,
            token: &token("op-overflow"),
            amount: 1,
            now: 0,
            lease_ttl: 50,
        },
    );
    assert_eq!(overflow, Err(GrantError::BudgetExhausted));

    assert_eq!(
        registry.commit(grant_id, epoch, &token("op-0"), 1),
        Ok(SpendOutcome::Committed)
    );
    assert_eq!(
        registry.commit(grant_id, epoch, &token("op-1"), 1),
        Ok(SpendOutcome::Committed)
    );
    let grant = registry.grant(grant_id).unwrap();
    assert_eq!((grant.budget_reserved(), grant.budget_spent()), (10, 20));
}

// ---------------------------------------------------------------------------
// Leases: expiry releases headroom; late commits fail closed.
// ---------------------------------------------------------------------------

#[test]
fn lease_expiry_releases_headroom_and_late_commits_fail_closed() {
    let (mut registry, grant_id) = registry_with(20);
    let epoch = registry.grant(grant_id).unwrap().epoch();
    assert_eq!(
        registry.reserve(
            grant_id,
            &ReservationInput {
                epoch,
                node: NODE,
                token: &token("op-a"),
                amount: 20,
                now: 0,
                lease_ttl: 50
            }
        ),
        Ok(SpendOutcome::Reserved)
    );

    assert_eq!(registry.expire_leases(grant_id, 51), 1);
    let grant = registry.grant(grant_id).unwrap();
    assert_eq!(grant.budget_reserved(), 0);
    assert_eq!(registry.live_leases(grant_id), 0);

    let late = registry.commit(grant_id, epoch, &token("op-a"), 52);
    assert_eq!(late, Ok(SpendOutcome::Retry));
    assert_eq!(registry.grant(grant_id).unwrap().budget_spent(), 0);
    assert_eq!(
        registry.commit(grant_id, epoch, &token("op-a"), 53),
        Ok(SpendOutcome::Retry),
        "the same expired token never settles on any later attempt"
    );

    assert_eq!(
        registry.reserve(
            grant_id,
            &ReservationInput {
                epoch,
                node: NODE,
                token: &token("op-b"),
                amount: 20,
                now: 52,
                lease_ttl: 50
            }
        ),
        Ok(SpendOutcome::Reserved)
    );
    assert_eq!(
        registry.commit(grant_id, epoch, &token("op-b"), 60),
        Ok(SpendOutcome::Committed)
    );
    assert_eq!(registry.grant(grant_id).unwrap().budget_spent(), 20);
}

#[test]
fn in_flight_committed_effects_survive_revocation_but_deny_further_use() {
    let (mut registry, grant_id) = registry_with(50);
    let epoch = registry.grant(grant_id).unwrap().epoch();

    assert_eq!(
        registry.reserve(
            grant_id,
            &ReservationInput {
                epoch,
                node: NODE,
                token: &token("landed"),
                amount: 10,
                now: 0,
                lease_ttl: 50
            }
        ),
        Ok(SpendOutcome::Reserved)
    );
    assert_eq!(
        registry.reserve(
            grant_id,
            &ReservationInput {
                epoch,
                node: NODE,
                token: &token("inflight"),
                amount: 10,
                now: 0,
                lease_ttl: 50
            }
        ),
        Ok(SpendOutcome::Reserved)
    );
    assert_eq!(
        registry.commit(grant_id, epoch, &token("landed"), 1),
        Ok(SpendOutcome::Committed)
    );

    registry.revoke(grant_id).expect("revoke");
    let landed = registry.grant(grant_id).unwrap();
    assert_eq!(landed.budget_spent(), 10, "committed effects stay counted");
    assert_eq!(landed.epoch(), 0);
    let late = registry.commit(grant_id, epoch, &token("inflight"), 2);
    assert_eq!(late, Err(GrantError::GrantRevoked));
    let reserve_after = registry.reserve(
        grant_id,
        &ReservationInput {
            epoch,
            node: NODE,
            token: &token("post"),
            amount: 1,
            now: 2,
            lease_ttl: 50,
        },
    );
    assert_eq!(reserve_after, Err(GrantError::GrantRevoked));

    let v0 = registry.reserve(
        grant_id,
        &ReservationInput {
            epoch: 0,
            node: NODE,
            token: &token("v0"),
            amount: 1,
            now: 2,
            lease_ttl: 50,
        },
    );
    assert_eq!(v0, Err(GrantError::GrantRevoked));
}

// ---------------------------------------------------------------------------
// Stale epoch and cross-node (V0-style) reuse deny.
// ---------------------------------------------------------------------------

#[test]
fn stale_epochs_and_cross_node_reuse_deny() {
    let (mut registry, grant_id) = registry_with(100);
    let epoch = registry.grant(grant_id).unwrap().epoch();

    assert_eq!(
        registry.reserve(
            grant_id,
            &ReservationInput {
                epoch: epoch + 900,
                node: NODE,
                token: &token("future"),
                amount: 5,
                now: 0,
                lease_ttl: 50
            }
        ),
        Err(GrantError::StaleEpoch)
    );

    assert_eq!(
        registry.reserve(
            grant_id,
            &ReservationInput {
                epoch,
                node: "node-2",
                token: &token("other-node"),
                amount: 5,
                now: 0,
                lease_ttl: 50
            }
        ),
        Err(GrantError::WrongNode)
    );

    assert_eq!(
        registry.reserve(
            grant_id,
            &ReservationInput {
                epoch,
                node: NODE,
                token: &token("honest"),
                amount: 5,
                now: 0,
                lease_ttl: 50
            }
        ),
        Ok(SpendOutcome::Reserved)
    );

    let renewed = registry.renew(grant_id, 40).expect("renew");
    assert_eq!(renewed.epoch(), epoch + 1);
    assert_eq!(
        registry.commit(grant_id, epoch, &token("honest"), 1),
        Err(GrantError::StaleEpoch),
        "renewal ends prior leases: nothing settles under a dead epoch"
    );
    assert_eq!(
        registry.reserve(
            grant_id,
            &ReservationInput {
                epoch,
                node: NODE,
                token: &token("late"),
                amount: 5,
                now: 1,
                lease_ttl: 50
            }
        ),
        Err(GrantError::StaleEpoch)
    );
}

// ---------------------------------------------------------------------------
// Durable accounting: replacement and restarts never reset; the only
// fresh budget is the administered renewal.
// ---------------------------------------------------------------------------

#[test]
fn replacement_and_restart_never_reset_the_durable_ledger() {
    let (mut registry, grant_id) = registry_with(100);
    let epoch = registry.grant(grant_id).unwrap().epoch();

    registry
        .admit_instance(
            grant_id,
            &BindingPresentation {
                identity_digest: IDENTITY,
                principal: "workload-a",
                artifact_digest: ARTIFACT,
                policy_digest: POLICY,
                schema_digest: SCHEMA,
                adapter: ADAPTER,
                provider_account: ACCOUNT,
                credential_reference: CREDENTIAL,
                node: NODE,
            },
        )
        .expect("admit");
    assert_eq!(
        registry.reserve(
            grant_id,
            &ReservationInput {
                epoch,
                node: NODE,
                token: &token("spend-1"),
                amount: 10,
                now: 0,
                lease_ttl: 50
            }
        ),
        Ok(SpendOutcome::Reserved)
    );
    assert_eq!(
        registry.commit(grant_id, epoch, &token("spend-1"), 1),
        Ok(SpendOutcome::Committed)
    );
    let replaced = registry
        .replace_binding(
            grant_id,
            &BindingPresentation {
                identity_digest: IDENTITY,
                principal: "workload-a",
                artifact_digest: ARTIFACT,
                policy_digest: POLICY,
                schema_digest: SCHEMA,
                adapter: ADAPTER,
                provider_account: ACCOUNT,
                credential_reference: CREDENTIAL,
                node: NODE,
            },
        )
        .expect("replace binding");
    assert_eq!(
        replaced.budget_spent(),
        10,
        "replacement never resets counters"
    );
    assert_eq!(
        replaced.epoch(),
        epoch,
        "replacement never rotates the epoch"
    );

    assert_eq!(
        registry.commit(grant_id, epoch, &token("spend-1"), 2),
        Ok(SpendOutcome::Retry)
    );
    assert_eq!(
        registry.reserve(
            grant_id,
            &ReservationInput {
                epoch,
                node: NODE,
                token: &token("spend-2"),
                amount: 5,
                now: 2,
                lease_ttl: 50
            }
        ),
        Ok(SpendOutcome::Reserved)
    );
    assert_eq!(
        registry.commit(grant_id, epoch, &token("spend-2"), 3),
        Ok(SpendOutcome::Committed)
    );
    assert_eq!(registry.grant(grant_id).unwrap().budget_spent(), 15);

    let after_durable_spend = registry.spend(grant_id, epoch, 1).expect("durable spend");
    assert_eq!(
        after_durable_spend.budget_spent(),
        16,
        "durable spend continues under the current epoch"
    );

    assert_eq!(
        registry.spend(grant_id, 0, 1),
        Err(GrantError::StaleEpoch),
        "a counterless replica presenting epoch 0 fails closed"
    );
}

#[test]
fn revocation_is_terminal_and_the_epoch_never_rewinds() {
    let (mut registry, grant_id) = registry_with(50);
    let epoch = registry.grant(grant_id).unwrap().epoch();
    assert_eq!(
        registry.reserve(
            grant_id,
            &ReservationInput {
                epoch,
                node: NODE,
                token: &token("settled"),
                amount: 10,
                now: 0,
                lease_ttl: 50
            }
        ),
        Ok(SpendOutcome::Reserved)
    );
    assert_eq!(
        registry.commit(grant_id, epoch, &token("settled"), 1),
        Ok(SpendOutcome::Committed)
    );
    registry.revoke(grant_id).expect("revoke");

    assert_eq!(
        registry.renew(grant_id, 100),
        Err(GrantError::GrantRevoked),
        "a revoked grant is terminal; renewal cannot resurrect it"
    );
    let grant = registry.grant(grant_id).unwrap();
    assert_eq!(grant.epoch(), 0, "the epoch counter never rewinds");
    assert_eq!(
        grant.budget_spent(),
        10,
        "the pre-revocation ledger stays counted"
    );
    assert_eq!(
        grant.budget_reserved(),
        0,
        "no phantom reservation on a dead grant"
    );

    assert_eq!(
        registry.reserve(
            grant_id,
            &ReservationInput {
                epoch,
                node: NODE,
                token: &token("post-revoke"),
                amount: 1,
                now: 2,
                lease_ttl: 50
            }
        ),
        Err(GrantError::GrantRevoked)
    );
    assert_eq!(
        registry.commit(grant_id, epoch, &token("settled"), 2),
        Err(GrantError::GrantRevoked)
    );
}

// ---------------------------------------------------------------------------
// Token validation refusals.
// ---------------------------------------------------------------------------

#[test]
fn malformed_tokens_and_degenerate_leases_refuse() {
    let (mut registry, grant_id) = registry_with(100);
    let epoch = registry.grant(grant_id).unwrap().epoch();
    for value in ["", "has space", &*"x".repeat(65), "control\u{7f}"] {
        assert!(
            OperationToken::new(value).is_err(),
            "token {value:?} must refuse"
        );
    }

    assert_eq!(
        registry.reserve(
            grant_id,
            &ReservationInput {
                epoch,
                node: NODE,
                token: &token("zero-amount"),
                amount: 0,
                now: 0,
                lease_ttl: 50
            }
        ),
        Err(GrantError::InvalidRequest)
    );
    assert_eq!(
        registry.reserve(
            grant_id,
            &ReservationInput {
                epoch,
                node: NODE,
                token: &token("zero-lease"),
                amount: 5,
                now: 0,
                lease_ttl: 0
            }
        ),
        Err(GrantError::InvalidRequest)
    );

    assert_eq!(
        registry.reserve(
            grant_id,
            &ReservationInput {
                epoch,
                node: NODE,
                token: &token("too-much"),
                amount: 101,
                now: 0,
                lease_ttl: 50
            }
        ),
        Err(GrantError::BudgetExhausted)
    );
    let _ = DeploymentGrant::grant_id(&registry.grant(grant_id).unwrap());
}
