#![forbid(unsafe_code)]
//! Acceptance tests for issue #48: revocation and durable grant-budget
//! semantics — linearized admission with reservations, idempotent
//! retries, leases with fail-closed expiry, in-flight committed effects
//! counted without double-counting, and stale-epoch / revoked /
//! cross-node (V0) presentations denied.

use sovereign::grant::{
    DeploymentGrant, GrantError, GrantRegistry, GrantRequest, OperationToken, SpendOutcome,
};

const ARTIFACT: &str = "artifact-sha256";
const POLICY: &str = "policy-sha256";
const SCHEMA: &str = "schema-sha256";
const ADAPTER: &str = "adapter-1.2.3";
const ACCOUNT: &str = "provider://account-a";
const CREDENTIAL: &str = "vault://secrets/payments";
const NODE: &str = "node-1";

fn request(principal: &str, budget: u64) -> GrantRequest {
    GrantRequest::new(
        principal, ARTIFACT, POLICY, SCHEMA, ADAPTER, ACCOUNT, CREDENTIAL, NODE,
        2,      // replica ceiling
        budget, // durable budget total
    )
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
    let first = registry.reserve(grant_id, grant_epoch, NODE, &token("op-1"), 10, 0, 50);
    assert!(matches!(first, Ok(SpendOutcome::Reserved)), "for {first:?}");
    // Concurrent submission of the SAME token: the first decision stands;
    // no new budget is consumed and the effect can never double-count.
    let retry = registry.reserve(grant_id, grant_epoch, NODE, &token("op-1"), 10, 1, 50);
    assert_eq!(retry, Ok(SpendOutcome::Retry));
    let grant = registry.grant(grant_id).unwrap();
    assert_eq!(grant.budget_reserved(), 10, "retry must not reserve twice");
    assert_eq!(grant.budget_spent(), 0);
    // Commit within the lease settles exactly once.
    let commit = registry.commit(grant_id, grant_epoch, &token("op-1"), 10);
    assert_eq!(commit, Ok(SpendOutcome::Committed));
    let grant = registry.grant(grant_id).unwrap();
    assert_eq!((grant.budget_reserved(), grant.budget_spent()), (0, 10));
    // A committed token re-presented (reserve or commit) is idempotent.
    let again = registry.reserve(grant_id, grant_epoch, NODE, &token("op-1"), 10, 11, 50);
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
            epoch,
            NODE,
            &token(&format!("op-{index}")),
            10,
            0,
            50,
        );
        assert_eq!(outcome, Ok(SpendOutcome::Reserved), "for op-{index}");
    }
    // 30 of 30 reserved: the next admission must fail closed.
    let overflow = registry.reserve(grant_id, epoch, NODE, &token("op-overflow"), 1, 0, 50);
    assert_eq!(overflow, Err(GrantError::BudgetExhausted));
    // Committing two keeps the third reserved; nothing is lost.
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
        registry.reserve(grant_id, epoch, NODE, &token("op-a"), 20, 0, 50),
        Ok(SpendOutcome::Reserved)
    );
    // Expire the lease: the slot returns to headroom.
    assert_eq!(registry.expire_leases(grant_id, 51), 1);
    let grant = registry.grant(grant_id).unwrap();
    assert_eq!(grant.budget_reserved(), 0);
    assert_eq!(registry.live_leases(grant_id), 0);
    // A late commit of the released token cannot settle: the tombstone
    // answers Retry (the refusal stands; both expiry paths agree), the
    // slot is never re-borrowed, and no unaccounted effect remains.
    let late = registry.commit(grant_id, epoch, &token("op-a"), 52);
    assert_eq!(late, Ok(SpendOutcome::Retry));
    assert_eq!(registry.grant(grant_id).unwrap().budget_spent(), 0);
    assert_eq!(
        registry.commit(grant_id, epoch, &token("op-a"), 53),
        Ok(SpendOutcome::Retry),
        "the same expired token never settles on any later attempt"
    );
    // The released headroom is honestly usable again.
    assert_eq!(
        registry.reserve(grant_id, epoch, NODE, &token("op-b"), 20, 52, 50),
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
    // Two in-flight operations; one commits BEFORE revocation.
    assert_eq!(
        registry.reserve(grant_id, epoch, NODE, &token("landed"), 10, 0, 50),
        Ok(SpendOutcome::Reserved)
    );
    assert_eq!(
        registry.reserve(grant_id, epoch, NODE, &token("inflight"), 10, 0, 50),
        Ok(SpendOutcome::Reserved)
    );
    assert_eq!(
        registry.commit(grant_id, epoch, &token("landed"), 1),
        Ok(SpendOutcome::Committed)
    );
    // Concurrent revocation: everything still in flight fails closed,
    // while the committed effect stays counted in the durable ledger.
    registry.revoke(grant_id).expect("revoke");
    let landed = registry.grant(grant_id).unwrap();
    assert_eq!(landed.budget_spent(), 10, "committed effects stay counted");
    assert_eq!(landed.epoch(), 0);
    let late = registry.commit(grant_id, epoch, &token("inflight"), 2);
    assert_eq!(late, Err(GrantError::GrantRevoked));
    let reserve_after = registry.reserve(grant_id, epoch, NODE, &token("post"), 1, 2, 50);
    assert_eq!(reserve_after, Err(GrantError::GrantRevoked));
    // Presenting the revoked (epoch-0) marker denies: the V0 analogue.
    let v0 = registry.reserve(grant_id, 0, NODE, &token("v0"), 1, 2, 50);
    assert_eq!(v0, Err(GrantError::GrantRevoked));
}

// ---------------------------------------------------------------------------
// Stale epoch and cross-node (V0-style) reuse deny.
// ---------------------------------------------------------------------------

#[test]
fn stale_epochs_and_cross_node_reuse_deny() {
    let (mut registry, grant_id) = registry_with(100);
    let epoch = registry.grant(grant_id).unwrap().epoch();
    // A stale-epoch presentation (an epoch from before a renewal) denies.
    assert_eq!(
        registry.reserve(grant_id, epoch + 900, NODE, &token("future"), 5, 0, 50),
        Err(GrantError::StaleEpoch)
    );
    // Cross-node reuse of a single-node grant denies (V0 analogue).
    assert_eq!(
        registry.reserve(grant_id, epoch, "node-2", &token("other-node"), 5, 0, 50),
        Err(GrantError::WrongNode)
    );
    // The current epoch and node still reserve.
    assert_eq!(
        registry.reserve(grant_id, epoch, NODE, &token("honest"), 5, 0, 50),
        Ok(SpendOutcome::Reserved)
    );
    // Renewal is the only fresh epoch, and stale presents deny after it.
    let renewed = registry.renew(grant_id, 40).expect("renew");
    assert_eq!(renewed.epoch(), epoch + 1);
    assert_eq!(
        registry.commit(grant_id, epoch, &token("honest"), 1),
        Err(GrantError::StaleEpoch),
        "renewal ends prior leases: nothing settles under a dead epoch"
    );
    assert_eq!(
        registry.reserve(grant_id, epoch, NODE, &token("late"), 5, 1, 50),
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
    // Bind, commit, and replace the instance: accounting carries over.
    registry
        .admit_instance(
            grant_id,
            "workload-a",
            ARTIFACT,
            POLICY,
            SCHEMA,
            ADAPTER,
            ACCOUNT,
            CREDENTIAL,
            NODE,
        )
        .expect("admit");
    assert_eq!(
        registry.reserve(grant_id, epoch, NODE, &token("spend-1"), 10, 0, 50),
        Ok(SpendOutcome::Reserved)
    );
    assert_eq!(
        registry.commit(grant_id, epoch, &token("spend-1"), 1),
        Ok(SpendOutcome::Committed)
    );
    let replaced = registry
        .replace_binding(
            grant_id,
            "workload-a",
            ARTIFACT,
            POLICY,
            SCHEMA,
            ADAPTER,
            ACCOUNT,
            CREDENTIAL,
            NODE,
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
    // There is no reset path: further spend continues the same ledger.
    assert_eq!(
        registry.commit(grant_id, epoch, &token("spend-1"), 2),
        Ok(SpendOutcome::Retry)
    );
    assert_eq!(
        registry.reserve(grant_id, epoch, NODE, &token("spend-2"), 5, 2, 50),
        Ok(SpendOutcome::Reserved)
    );
    assert_eq!(
        registry.commit(grant_id, epoch, &token("spend-2"), 3),
        Ok(SpendOutcome::Committed)
    );
    assert_eq!(registry.grant(grant_id).unwrap().budget_spent(), 15);
    // A hypothetical replica that lost its own counters cannot re-derive
    // a fresh budget: the durable ledger is the registry's, and presenting
    // anything else than the current epoch fails closed.
    let after_durable_spend = registry.spend(grant_id, epoch, 1).expect("durable spend");
    assert_eq!(
        after_durable_spend.budget_spent(),
        16,
        "durable spend continues under the current epoch"
    );
    // Epoch 0 is refused (revoked-or-unissued presentations of the
    // zero marker are stale and never admitted).
    assert_eq!(
        registry.spend(grant_id, 0, 1),
        Err(GrantError::StaleEpoch),
        "a counterless replica presenting epoch 0 fails closed"
    );
}

#[test]
fn revocation_is_terminal_and_the_epoch_never_rewinds() {
    // Fresh-review HIGH fix: revoke + renew must never resurrect budget
    // or re-admit dead identities - revocation is terminal, and a fresh
    // budget requires a NEW grant through the approval path.
    let (mut registry, grant_id) = registry_with(50);
    let epoch = registry.grant(grant_id).unwrap().epoch();
    assert_eq!(
        registry.reserve(grant_id, epoch, NODE, &token("settled"), 10, 0, 50),
        Ok(SpendOutcome::Reserved)
    );
    assert_eq!(
        registry.commit(grant_id, epoch, &token("settled"), 1),
        Ok(SpendOutcome::Committed)
    );
    registry.revoke(grant_id).expect("revoke");
    // Renewal on the revoked marker refuses: no budget reset, no epoch
    // rewind, and the settled pre-revocation ledger is never erased.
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
    // A presentation of the never-again-valid epoch-1 is refused.
    assert_eq!(
        registry.reserve(grant_id, epoch, NODE, &token("post-revoke"), 1, 2, 50),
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
    // A zero amount and a zero lease TTL are structurally invalid.
    assert_eq!(
        registry.reserve(grant_id, epoch, NODE, &token("zero-amount"), 0, 0, 50),
        Err(GrantError::InvalidRequest)
    );
    assert_eq!(
        registry.reserve(grant_id, epoch, NODE, &token("zero-lease"), 5, 0, 0),
        Err(GrantError::InvalidRequest)
    );
    // Budget exhaustion still fails closed for honest large amounts.
    assert_eq!(
        registry.reserve(grant_id, epoch, NODE, &token("too-much"), 101, 0, 50),
        Err(GrantError::BudgetExhausted)
    );
    let _ = DeploymentGrant::grant_id(&registry.grant(grant_id).unwrap());
}
