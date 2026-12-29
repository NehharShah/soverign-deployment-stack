#![forbid(unsafe_code)]
//! Acceptance tests for issue #24: approved deployment grants bind the full
//! tuple atomically, durable budgets never reset through replacement or
//! cloning, retargeting denies, stale epochs deny, and cross-node use is
//! rejected (INV-004/005/006/011/012).

use sovereign::grant::{
    BindingPresentation, DeploymentGrant, GrantError, GrantRegistry, GrantRequest,
    GrantRequestInput,
};

const IDENTITY: &str = "eeddf1ceff6e6d41bba27de88f777ea49f37b2585cf67d95e5fd80f8b0888d94";
const ARTIFACT: &str = "artifact-sha256";
const POLICY: &str = "policy-sha256";
const SCHEMA: &str = "schema-sha256";
const ADAPTER: &str = "adapter-1.2.3";
const ACCOUNT: &str = "provider://account-a";
const CREDENTIAL: &str = "vault://secrets/payments";
const NODE: &str = "node-1";

fn request(principal: &str) -> GrantRequest {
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
        budget_total: 100,
    })
    .expect("valid request")
}

fn admit(
    registry: &mut GrantRegistry,
    grant_id: u64,
    principal: &str,
) -> Result<DeploymentGrant, GrantError> {
    registry.admit_instance(
        grant_id,
        &BindingPresentation {
            identity_digest: IDENTITY,
            principal,
            artifact_digest: ARTIFACT,
            policy_digest: POLICY,
            schema_digest: SCHEMA,
            adapter: ADAPTER,
            provider_account: ACCOUNT,
            credential_reference: CREDENTIAL,
            node: NODE,
        },
    )
}

fn replace(
    registry: &mut GrantRegistry,
    grant_id: u64,
    principal: &str,
) -> Result<DeploymentGrant, GrantError> {
    registry.replace_binding(
        grant_id,
        &BindingPresentation {
            identity_digest: IDENTITY,
            principal,
            artifact_digest: ARTIFACT,
            policy_digest: POLICY,
            schema_digest: SCHEMA,
            adapter: ADAPTER,
            provider_account: ACCOUNT,
            credential_reference: CREDENTIAL,
            node: NODE,
        },
    )
}

#[test]
fn approval_records_the_full_tuple_atomically() {
    let mut registry = GrantRegistry::new();
    let grant = registry.approve(request("payments"));
    assert_eq!(grant.principal(), "payments");
    assert_eq!(grant.epoch(), 1);
    assert_eq!(grant.replica_ceiling(), 2);
    assert_eq!(grant.budget_total(), 100);
    assert_eq!(grant.budget_reserved(), 0);
    assert_eq!(grant.budget_spent(), 0);
    assert_eq!(grant.provider_account(), ACCOUNT);
    assert_eq!(grant.credential_reference(), CREDENTIAL);
    assert_eq!(grant.adapter(), ADAPTER);
    assert_eq!(grant.schema_digest(), SCHEMA);
    assert_eq!(grant.node(), NODE);
    assert_eq!(grant.artifact_digest(), ARTIFACT);
    assert_eq!(grant.policy_digest(), POLICY);
}

#[test]
fn admission_binds_only_the_exact_tuple_and_node() {
    let mut registry = GrantRegistry::new();
    let grant = registry.approve(request("payments"));
    assert_eq!(
        registry.admit_instance(
            grant.grant_id(),
            &BindingPresentation {
                principal: "payments",
                identity_digest: IDENTITY,
                artifact_digest: ARTIFACT,
                policy_digest: "policy-drift",
                schema_digest: SCHEMA,
                adapter: ADAPTER,
                provider_account: ACCOUNT,
                credential_reference: CREDENTIAL,
                node: NODE
            }
        ),
        Err(GrantError::DigestMismatch)
    );
    assert_eq!(
        registry.admit_instance(
            grant.grant_id(),
            &BindingPresentation {
                principal: "payments",
                identity_digest: IDENTITY,
                artifact_digest: "artifact-drift",
                policy_digest: POLICY,
                schema_digest: SCHEMA,
                adapter: ADAPTER,
                provider_account: ACCOUNT,
                credential_reference: CREDENTIAL,
                node: NODE
            }
        ),
        Err(GrantError::DigestMismatch)
    );
    assert_eq!(
        registry.admit_instance(
            grant.grant_id(),
            &BindingPresentation {
                principal: "payments",
                identity_digest: IDENTITY,
                artifact_digest: ARTIFACT,
                policy_digest: POLICY,
                schema_digest: "schema-drift",
                adapter: ADAPTER,
                provider_account: ACCOUNT,
                credential_reference: CREDENTIAL,
                node: NODE
            }
        ),
        Err(GrantError::DigestMismatch)
    );
    assert_eq!(
        registry.admit_instance(
            grant.grant_id(),
            &BindingPresentation {
                principal: "payments",
                identity_digest: IDENTITY,
                artifact_digest: ARTIFACT,
                policy_digest: POLICY,
                schema_digest: SCHEMA,
                adapter: "adapter-drift",
                provider_account: ACCOUNT,
                credential_reference: CREDENTIAL,
                node: NODE
            }
        ),
        Err(GrantError::DigestMismatch)
    );
    assert_eq!(
        registry.admit_instance(
            grant.grant_id(),
            &BindingPresentation {
                principal: "attacker",
                identity_digest: IDENTITY,
                artifact_digest: ARTIFACT,
                policy_digest: POLICY,
                schema_digest: SCHEMA,
                adapter: ADAPTER,
                provider_account: ACCOUNT,
                credential_reference: CREDENTIAL,
                node: NODE
            }
        ),
        Err(GrantError::PrincipalMismatch)
    );
    assert_eq!(
        registry.admit_instance(
            grant.grant_id(),
            &BindingPresentation {
                principal: "payments",
                identity_digest: IDENTITY,
                artifact_digest: ARTIFACT,
                policy_digest: POLICY,
                schema_digest: SCHEMA,
                adapter: ADAPTER,
                provider_account: ACCOUNT,
                credential_reference: CREDENTIAL,
                node: "node-2"
            }
        ),
        Err(GrantError::WrongNode)
    );
    assert_eq!(
        registry.admit_instance(
            999,
            &BindingPresentation {
                principal: "payments",
                identity_digest: IDENTITY,
                artifact_digest: ARTIFACT,
                policy_digest: POLICY,
                schema_digest: SCHEMA,
                adapter: ADAPTER,
                provider_account: ACCOUNT,
                credential_reference: CREDENTIAL,
                node: NODE
            }
        ),
        Err(GrantError::NoSuchGrant)
    );
    assert!(admit(&mut registry, grant.grant_id(), "payments").is_ok());
}

#[test]
fn a_clone_attempt_denies_at_the_replica_ceiling_per_identity() {
    let mut registry = GrantRegistry::new();
    let grant = registry.approve(request("payments"));
    assert!(admit(&mut registry, grant.grant_id(), "payments").is_ok());
    assert_eq!(
        admit(&mut registry, grant.grant_id(), "payments"),
        Err(GrantError::ReplicaCeilingExhausted),
        "a cloned instance readmitted under the same identity"
    );
    assert_eq!(
        admit(&mut registry, grant.grant_id(), "billing"),
        Err(GrantError::PrincipalMismatch),
        "a different workload cannot bind under another principal's grant"
    );
}

#[test]
fn budget_accounting_is_durable_across_replacement() {
    let mut registry = GrantRegistry::new();
    let grant = registry.approve(request("payments"));
    assert!(admit(&mut registry, grant.grant_id(), "payments").is_ok());
    let admitted = registry.grant(grant.grant_id()).expect("grant");
    let reserved_before = admitted.budget_reserved();
    let spent = registry
        .spend(grant.grant_id(), grant.epoch(), 30)
        .expect("spend under the current epoch");
    assert_eq!(spent.budget_spent(), 30);
    let replaced = replace(&mut registry, grant.grant_id(), "payments").expect("replacement");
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
    let admitted = registry.grant(grant.grant_id()).expect("grant");
    assert_eq!(admitted.budget_reserved(), 50, "proportional reservation");
    registry
        .spend(grant.grant_id(), grant.epoch(), 50)
        .expect("spend up to the unreserved remainder");
    assert_eq!(
        registry.spend(grant.grant_id(), grant.epoch(), 1),
        Err(GrantError::BudgetExhausted),
        "spend ignores live reservations"
    );
    assert_eq!(
        replace(&mut registry, grant.grant_id(), "payments").and_then(|replaced| registry.spend(
            grant.grant_id(),
            replaced.epoch(),
            1
        )),
        Err(GrantError::BudgetExhausted)
    );
}

#[test]
fn retargeting_the_account_or_credential_denies() {
    let mut registry = GrantRegistry::new();
    let grant = registry.approve(request("payments"));
    let retargeted_account = GrantRequest::new(GrantRequestInput {
        principal: "payments",
        artifact_digest: ARTIFACT,
        policy_digest: POLICY,
        schema_digest: SCHEMA,
        adapter: ADAPTER,
        provider_account: "provider://attacker",
        credential_reference: CREDENTIAL,
        node: NODE,
        replica_ceiling: 2,
        budget_total: 100,
        identity_digest: IDENTITY,
    })
    .expect("valid request");
    assert_eq!(
        registry.retarget(grant.grant_id(), retargeted_account),
        Err(GrantError::TupleImmutable),
        "an ordinary controller retargeted the provider account under an unchanged grant"
    );
    let retargeted_credential = GrantRequest::new(GrantRequestInput {
        principal: "payments",
        artifact_digest: ARTIFACT,
        policy_digest: POLICY,
        schema_digest: SCHEMA,
        adapter: ADAPTER,
        provider_account: ACCOUNT,
        credential_reference: "vault://attacker/credentials",
        node: NODE,
        replica_ceiling: 2,
        budget_total: 100,
        identity_digest: IDENTITY,
    })
    .expect("valid request");
    assert_eq!(
        registry.retarget(grant.grant_id(), retargeted_credential),
        Err(GrantError::TupleImmutable)
    );
    let after = registry.grant(grant.grant_id()).expect("grant");
    assert_eq!(after.provider_account(), ACCOUNT);
    assert_eq!(after.credential_reference(), CREDENTIAL);
}

#[test]
fn stale_epochs_deny_after_renewal_and_renewal_is_the_only_reset() {
    let mut registry = GrantRegistry::new();
    let grant = registry.approve(request("payments"));
    assert!(admit(&mut registry, grant.grant_id(), "payments").is_ok());
    registry
        .spend(grant.grant_id(), grant.epoch(), 50)
        .expect("spend");
    let renewed = registry.renew(grant.grant_id(), 200).expect("renewal");
    assert_eq!(renewed.epoch(), 2);
    assert_eq!(renewed.budget_total(), 200);
    assert_eq!(renewed.budget_spent(), 0);
    assert_eq!(
        registry.spend(grant.grant_id(), grant.epoch(), 1),
        Err(GrantError::StaleEpoch),
        "the old epoch still spends after renewal"
    );
    assert!(registry.spend(grant.grant_id(), renewed.epoch(), 1).is_ok());
}

#[test]
fn replacement_does_not_bypass_renewal() {
    let mut registry = GrantRegistry::new();
    let grant = registry.approve(request("payments"));
    assert!(admit(&mut registry, grant.grant_id(), "payments").is_ok());
    registry
        .spend(grant.grant_id(), grant.epoch(), 40)
        .expect("spend");
    let replaced = replace(&mut registry, grant.grant_id(), "payments").expect("replacement");
    assert_eq!(
        replaced.budget_spent(),
        40,
        "replacement reset durable accounting"
    );
    assert_eq!(
        replaced.epoch(),
        grant.epoch(),
        "replacement started a new epoch"
    );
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
            GrantRequest::new(GrantRequestInput {
                principal: &principal,
                artifact_digest: artifact,
                policy_digest: policy,
                schema_digest: schema,
                adapter,
                provider_account: account,
                credential_reference: credential,
                node,
                replica_ceiling: replicas,
                budget_total: budget,
                identity_digest: IDENTITY,
            })
            .is_err(),
            "accepted invalid request"
        );
    }
    let p = "p".repeat(128);
    let a = "a".repeat(128);
    let pol = "p".repeat(128);
    let sch = "s".repeat(128);
    let ad = "ad".repeat(64);
    let acct = "acct".repeat(32);
    let cred = "cred".repeat(32);
    let node = "node".repeat(32);
    assert!(
        GrantRequest::new(GrantRequestInput {
            principal: &p,
            artifact_digest: &a,
            policy_digest: &pol,
            schema_digest: &sch,
            adapter: &ad,
            provider_account: &acct,
            credential_reference: &cred,
            node: &node,
            replica_ceiling: 1,
            budget_total: 1,
            identity_digest: IDENTITY,
        })
        .is_ok()
    );
}

#[test]
fn denial_reasons_name_the_failure_class() {
    assert_eq!(
        GrantError::InvalidRequest.to_string(),
        "grant request is structurally invalid"
    );
    assert_eq!(
        GrantError::NoSuchGrant.to_string(),
        "no grant with the presented id exists"
    );
    assert_eq!(
        GrantError::DigestMismatch.to_string(),
        "the presented tuple fields do not match the approved tuple; the tuple binds atomically"
    );
    assert_eq!(
        GrantError::PrincipalMismatch.to_string(),
        "the presented principal does not match the grant's approved workload"
    );
    assert_eq!(
        GrantError::WrongNode.to_string(),
        "the instance is not on the grant's permitted node; cross-node use is rejected"
    );
    assert_eq!(
        GrantError::ReplicaCeilingExhausted.to_string(),
        "the approved replica ceiling is exhausted; cloning denies"
    );
    assert_eq!(
        GrantError::BudgetExhausted.to_string(),
        "the approved durable budget is exhausted"
    );
    assert_eq!(
        GrantError::StaleEpoch.to_string(),
        "the presented budget epoch is stale; only the current epoch spends"
    );
    assert_eq!(GrantError::GrantRevoked.to_string(), "the grant is revoked");
    assert_eq!(
        GrantError::NoSuchBinding.to_string(),
        "the binding does not exist"
    );
    assert_eq!(
        GrantError::TupleImmutable.to_string(),
        "an approved tuple cannot be retargeted under an unchanged grant; a changed tuple is a new grant through the approval path"
    );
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
    assert_eq!(
        registry.grant(999),
        Err(GrantError::NoSuchGrant),
        "missing grant ids fail closed"
    );
}

#[test]
fn grants_are_never_confusable_across_ids() {
    let mut registry = GrantRegistry::new();
    let first = registry.approve(request("payments"));
    let second = registry.approve(
        GrantRequest::new(GrantRequestInput {
            principal: "billing",
            artifact_digest: ARTIFACT,
            policy_digest: POLICY,
            schema_digest: SCHEMA,
            adapter: ADAPTER,
            provider_account: "provider://account-b",
            credential_reference: "vault://secrets/billing",
            node: "node-2",
            replica_ceiling: 1,
            budget_total: 50,
            identity_digest: IDENTITY,
        })
        .expect("valid request"),
    );
    assert_ne!(first.grant_id(), second.grant_id());
    assert_ne!(first, second);
    assert_ne!(first.provider_account(), second.provider_account());
    assert_ne!(first.node(), second.node());
    assert!(admit(&mut registry, first.grant_id(), "payments").is_ok());
    assert_eq!(
        registry.admit_instance(
            first.grant_id(),
            &BindingPresentation {
                principal: "payments",
                identity_digest: IDENTITY,
                artifact_digest: ARTIFACT,
                policy_digest: POLICY,
                schema_digest: SCHEMA,
                adapter: ADAPTER,
                provider_account: ACCOUNT,
                credential_reference: CREDENTIAL,
                node: "node-2"
            }
        ),
        Err(GrantError::WrongNode),
        "grant two's node leaked into grant one's admission"
    );
    let _ = second;
}
