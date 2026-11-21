#![forbid(unsafe_code)]
//! Acceptance tests for issue #24: approved deployment grants bind the full
//! tuple atomically, durable budgets never reset through replacement or
//! cloning, retargeting denies, stale epochs deny, and cross-node use is
//! rejected (INV-004/005/006/011/012).

use sovereign::grant::{DeploymentGrant, GrantError, GrantRegistry, GrantRequest};

fn request(principal: &str) -> GrantRequest {
    GrantRequest::new(
        principal,
        "artifact-sha256",
        "policy-sha256",
        "schema-sha256",
        "adapter-1.2.3",
        "provider://account-a",
        "vault://secrets/payments",
        "node-1",
        2,   // replica ceiling: two workloads may bind
        100, // durable budget total
    )
    .expect("valid request")
}

fn admit(
    registry: &mut GrantRegistry,
    grant_id: u64,
    principal: &str,
) -> Result<DeploymentGrant, GrantError> {
    registry.admit_instance(
        grant_id,
        principal,
        "artifact-sha256",
        "policy-sha256",
        "node-1",
    )
}

#[test]
fn approval_records_the_full_tuple_atomically() {
    let mut registry = GrantRegistry::new();
    let grant = registry.approve(request("payments"));
    assert_eq!(grant.epoch(), 1);
    assert_eq!(grant.replica_ceiling(), 2);
    assert_eq!(grant.budget_total(), 100);
    assert_eq!(grant.budget_reserved(), 0);
    assert_eq!(grant.budget_spent(), 0);
    assert_eq!(grant.provider_account(), "provider://account-a");
    assert_eq!(grant.credential_reference(), "vault://secrets/payments");
    assert_eq!(grant.node(), "node-1");
    assert_eq!(grant.artifact_digest(), "artifact-sha256");
    assert_eq!(grant.policy_digest(), "policy-sha256");
}

#[test]
fn admission_binds_only_the_exact_tuple_and_node() {
    let mut registry = GrantRegistry::new();
    let grant = registry.approve(request("payments"));
    // Digest mismatch: policy bytes alone (or any single-field drift) deny —
    // the tuple binds atomically.
    assert_eq!(
        registry.admit_instance(
            grant.grant_id(),
            "payments",
            "artifact-sha256",
            "policy-drift",
            "node-1"
        ),
        Err(GrantError::DigestMismatch)
    );
    assert_eq!(
        registry.admit_instance(
            grant.grant_id(),
            "payments",
            "artifact-drift",
            "policy-sha256",
            "node-1"
        ),
        Err(GrantError::DigestMismatch)
    );
    // Cross-node admission is rejected in V0.
    assert_eq!(
        registry.admit_instance(
            grant.grant_id(),
            "payments",
            "artifact-sha256",
            "policy-sha256",
            "node-2"
        ),
        Err(GrantError::WrongNode)
    );
    // Unknown grants deny.
    assert_eq!(
        registry.admit_instance(
            999,
            "payments",
            "artifact-sha256",
            "policy-sha256",
            "node-1"
        ),
        Err(GrantError::NoSuchGrant)
    );
    // The exact tuple and node admit.
    assert!(admit(&mut registry, grant.grant_id(), "payments").is_ok());
}

#[test]
fn a_clone_attempt_denies_at_the_replica_ceiling_per_identity() {
    let mut registry = GrantRegistry::new();
    let grant = registry.approve(request("payments"));
    assert!(admit(&mut registry, grant.grant_id(), "payments").is_ok());
    // The SAME identity under the same grant is a clone: denied immediately.
    assert_eq!(
        admit(&mut registry, grant.grant_id(), "payments"),
        Err(GrantError::ReplicaCeilingExhausted),
        "a cloned instance readmitted under the same identity"
    );
    // A different workload can use the second replica slot.
    assert!(admit(&mut registry, grant.grant_id(), "billing").is_ok());
    // The ceiling is exhausted now.
    assert_eq!(
        admit(&mut registry, grant.grant_id(), "audit"),
        Err(GrantError::ReplicaCeilingExhausted)
    );
}

#[test]
fn budget_accounting_is_durable_across_replacement() {
    let mut registry = GrantRegistry::new();
    let grant = registry.approve(request("payments"));
    assert!(admit(&mut registry, grant.grant_id(), "payments").is_ok());
    let admitted = registry.grant(grant.grant_id());
    let reserved_before = admitted.budget_reserved();
    let spent = registry
        .spend(grant.grant_id(), grant.epoch(), 30)
        .expect("spend under the current epoch");
    assert_eq!(spent.budget_spent(), 30);
    // Replacement: the accounting carries over — no reset anywhere.
    let replaced = registry
        .replace_binding(
            grant.grant_id(),
            "payments",
            "artifact-sha256",
            "policy-sha256",
            "node-1",
        )
        .expect("replacement");
    assert_eq!(
        replaced.budget_spent(),
        30,
        "replacement reset the spent counter"
    );
    assert_eq!(
        replaced.budget_reserved(),
        reserved_before,
        "replacement reset the reservation"
    );
    assert_eq!(
        replaced.epoch(),
        grant.epoch(),
        "replacement changed the budget epoch"
    );
    assert_eq!(
        replaced.budget_total(),
        100,
        "replacement changed the total"
    );
}

#[test]
fn budget_exhaustion_denies_durably() {
    let mut registry = GrantRegistry::new();
    let grant = registry.approve(request("payments"));
    assert!(admit(&mut registry, grant.grant_id(), "payments").is_ok());
    registry
        .spend(grant.grant_id(), grant.epoch(), 100)
        .expect("spend");
    // The grant's budget is spent; further spends deny.
    assert_eq!(
        registry.spend(grant.grant_id(), grant.epoch(), 1),
        Err(GrantError::BudgetExhausted)
    );
    // A clone/replacement cannot conjure budget: the counters persist.
    assert_eq!(
        registry
            .replace_binding(
                grant.grant_id(),
                "payments",
                "artifact-sha256",
                "policy-sha256",
                "node-1"
            )
            .and_then(|replaced| registry.spend(grant.grant_id(), replaced.epoch(), 1)),
        Err(GrantError::BudgetExhausted)
    );
}

#[test]
fn retargeting_the_account_or_credential_denies() {
    let mut registry = GrantRegistry::new();
    let grant = registry.approve(request("payments"));
    // The substitution path: an ordinary controller tries to retarget the
    // account or credential reference under the unchanged grant.
    let retargeted_account = GrantRequest::new(
        "payments",
        "artifact-sha256",
        "policy-sha256",
        "schema-sha256",
        "adapter-1.2.3",
        "provider://attacker",
        "vault://secrets/payments",
        "node-1",
        2,
        100,
    )
    .expect("valid request");
    assert_eq!(
        registry.retarget(grant.grant_id(), retargeted_account),
        Err(GrantError::TupleImmutable),
        "an ordinary controller retargeted the provider account under an unchanged grant"
    );
    let retargeted_credential = GrantRequest::new(
        "payments",
        "artifact-sha256",
        "policy-sha256",
        "schema-sha256",
        "adapter-1.2.3",
        "provider://account-a",
        "vault://attacker/credentials",
        "node-1",
        2,
        100,
    )
    .expect("valid request");
    assert_eq!(
        registry.retarget(grant.grant_id(), retargeted_credential),
        Err(GrantError::TupleImmutable)
    );
    // The original tuple is untouched by both refusals.
    let after = registry.grant(grant.grant_id());
    assert_eq!(after.provider_account(), "provider://account-a");
    assert_eq!(after.credential_reference(), "vault://secrets/payments");
}

#[test]
fn stale_epochs_deny_after_renewal_and_renewal_is_the_only_reset() {
    let mut registry = GrantRegistry::new();
    let grant = registry.approve(request("payments"));
    assert!(admit(&mut registry, grant.grant_id(), "payments").is_ok());
    registry
        .spend(grant.grant_id(), grant.epoch(), 80)
        .expect("spend");
    // Renewal: the separately administered path starts a fresh epoch and budget.
    let renewed = registry.renew(grant.grant_id(), 200).expect("renewal");
    assert_eq!(renewed.epoch(), 2);
    assert_eq!(renewed.budget_total(), 200);
    assert_eq!(renewed.budget_spent(), 0);
    // The stale epoch denies.
    assert_eq!(
        registry.spend(grant.grant_id(), grant.epoch(), 1),
        Err(GrantError::StaleEpoch),
        "the old epoch still spends after renewal"
    );
    // The current epoch spends; the renewal is the only path that reset.
    assert!(registry.spend(grant.grant_id(), renewed.epoch(), 1).is_ok());
}

#[test]
fn replacement_does_not_bypass_renewal() {
    let mut registry = GrantRegistry::new();
    let grant = registry.approve(request("payments"));
    assert!(admit(&mut registry, grant.grant_id(), "payments").is_ok());
    registry
        .spend(grant.grant_id(), grant.epoch(), 90)
        .expect("spend");
    // Replacement does not reset, renew or freshen anything.
    let replaced = registry
        .replace_binding(
            grant.grant_id(),
            "payments",
            "artifact-sha256",
            "policy-sha256",
            "node-1",
        )
        .expect("replacement");
    assert_eq!(
        replaced.budget_spent(),
        90,
        "replacement reset durable accounting"
    );
    assert_eq!(
        replaced.epoch(),
        grant.epoch(),
        "replacement started a new epoch"
    );
    // The budget is nearly exhausted and stays that way.
    assert_eq!(
        registry.spend(grant.grant_id(), replaced.epoch(), 11),
        Err(GrantError::BudgetExhausted)
    );
}

#[test]
fn a_revoked_grant_denies_everything() {
    let mut registry = GrantRegistry::new();
    let grant = registry.approve(request("payments"));
    registry.revoke(grant.grant_id()).expect("revoke");
    assert_eq!(
        admit(&mut registry, grant.grant_id(), "payments"),
        Err(GrantError::GrantRevoked)
    );
    assert_eq!(
        registry.spend(grant.grant_id(), grant.epoch(), 1),
        Err(GrantError::GrantRevoked)
    );
    assert_eq!(
        registry.revoke(grant.grant_id()),
        Err(GrantError::GrantRevoked),
        "revocation is idempotent as a failure"
    );
}

#[test]
fn requests_are_validated_not_repaired() {
    let long = "x".repeat(129);
    let cases = [
        ("", "a", "p", "s", "ad", "acct", "cred", "node", 1, 1),
        ("p", "", "p", "s", "ad", "acct", "cred", "node", 1, 1),
        ("p", "a", "", "s", "ad", "acct", "cred", "node", 1, 1),
        ("p", "a", "p", "", "ad", "acct", "cred", "node", 1, 1),
        ("p", "a", "p", "s", "", "acct", "cred", "node", 1, 1),
        ("p", "a", "p", "s", "ad", "", "cred", "node", 1, 1),
        ("p", "a", "p", "s", "ad", "acct", "", "node", 1, 1),
        ("p", "a", "p", "s", "ad", "acct", "cred", "", 1, 1),
        ("p", "a", "p", "s", "ad", "acct", "cred", "node", 0, 1),
        ("p", "a", "p", "s", "ad", "acct", "cred", "node", 1, 0),
        (
            long.as_str(),
            "a",
            "p",
            "s",
            "ad",
            "acct",
            "cred",
            "node",
            1,
            1,
        ),
    ];
    type Case = (
        String,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        u32,
        u64,
    );
    let owned: Vec<Case> = cases
        .into_iter()
        .map(|(p, a, b, c, d, e, f, g, h, i)| (p.to_owned(), a, b, c, d, e, f, g, h, i))
        .collect();
    for (
        principal,
        artifact,
        policy,
        schema,
        adapter,
        account,
        credential,
        node,
        replicas,
        budget,
    ) in owned
    {
        assert!(
            GrantRequest::new(
                principal, artifact, policy, schema, adapter, account, credential, node, replicas,
                budget
            )
            .is_err(),
            "accepted invalid request"
        );
    }
    // The exact boundaries are accepted.
    assert!(
        GrantRequest::new(
            "p".repeat(128),
            "a".repeat(128),
            "p".repeat(128),
            "s".repeat(128),
            "ad".repeat(64),
            "acct".repeat(32),
            "cred".repeat(32),
            "node".repeat(32),
            1,
            1
        )
        .is_ok()
    );
}

#[test]
fn denial_reasons_name_the_failure_class() {
    for (error, expected) in [
        (GrantError::InvalidRequest, "structurally invalid"),
        (GrantError::NoSuchGrant, "no grant with the presented id"),
        (GrantError::DigestMismatch, "tuple binds atomically"),
        (GrantError::WrongNode, "cross-node use is rejected"),
        (GrantError::ReplicaCeilingExhausted, "cloning denies"),
        (GrantError::BudgetExhausted, "durable budget is exhausted"),
        (GrantError::StaleEpoch, "stale"),
        (GrantError::GrantRevoked, "revoked"),
        (GrantError::NoSuchBinding, "binding does not exist"),
        (
            GrantError::TupleImmutable,
            "cannot be retargeted under an unchanged grant",
        ),
    ] {
        assert!(
            error.to_string().contains(expected),
            "reason lost context: {error}"
        );
    }
}

#[test]
fn the_registry_is_deterministic_and_empty_safe() {
    let mut registry = GrantRegistry::new();
    assert_eq!(registry, GrantRegistry::new());
    assert_eq!(
        admit(&mut registry, 1, "payments"),
        Err(GrantError::NoSuchGrant),
        "an empty registry denies every admission"
    );
    let first = registry.approve(request("payments"));
    let rebuilt = {
        let mut other = GrantRegistry::new();
        other.approve(request("payments"))
    };
    assert_eq!(
        first, rebuilt,
        "identical approvals produce identical grants"
    );
}

#[test]
fn grants_are_never_confusable_across_ids() {
    let mut registry = GrantRegistry::new();
    let first = registry.approve(request("payments"));
    let second = registry.approve(
        GrantRequest::new(
            "billing",
            "artifact-sha256",
            "policy-sha256",
            "schema-sha256",
            "adapter-1.2.3",
            "provider://account-b",
            "vault://secrets/billing",
            "node-2",
            1,
            50,
        )
        .expect("valid request"),
    );
    assert_ne!(first.grant_id(), second.grant_id());
    assert_ne!(first, second);
    // Each grant's tuple independently governs its own admissions; the
    // opaque ids carry no cross-grant meaning.
    assert_ne!(first.provider_account(), second.provider_account());
    assert_ne!(first.node(), second.node());
    // Grant one's admissions are unaffected by grant two's existence.
    assert!(admit(&mut registry, first.grant_id(), "payments").is_ok());
    assert_eq!(
        registry.admit_instance(
            first.grant_id(),
            "audit",
            "artifact-sha256",
            "policy-sha256",
            "node-2"
        ),
        Err(GrantError::WrongNode),
        "grant two's node leaked into grant one's admission"
    );
    let _ = second;
}
