#![forbid(unsafe_code)]
//! Acceptance tests for issue #25: gateway enforcement decides before side
//! effects, with redacted audit and fail-closed identity/policy handling.

use sovereign::compile::CompiledPolicy;
use sovereign::enforcement::{
    AuditDecision, AuditOutcome, DenialClass, DispatchResult, EnforcementError, EnforcementGateway,
    OperationRequest, SideEffectJournal,
};
use sovereign::graph::AuthorityGraph;
use sovereign::identity::{HostFacts, InstanceRegistry, LaunchApproval};
use sovereign::manifest::Manifest;

const MANIFEST: &str = r#"{
    "version": 1,
    "workload": "payments",
    "capabilities": [
        { "name": "create", "operation": "payment.create",
          "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
          "constraints": [ { "kind": "max_request_bytes", "limit": 64 } ] },
        { "name": "read", "operation": "payment.read",
          "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
          "constraints": [ { "kind": "max_request_bytes", "limit": 4096 } ] }
    ]
}"#;

const FACTS: HostFacts = HostFacts {
    cid: 3,
    pid: 42,
    uid: 1000,
};

fn compiled() -> CompiledPolicy {
    let graph = AuthorityGraph::of(&Manifest::parse(MANIFEST.as_bytes()).expect("manifest"));
    CompiledPolicy::compile(&graph).expect("compile")
}

fn launched(registry: &mut InstanceRegistry, digest: &str) -> sovereign::identity::InstanceRecord {
    registry
        .launch(
            LaunchApproval::new("payments", "artifact-sha256", digest).expect("approval"),
            FACTS,
        )
        .expect("launch")
}

fn request(epoch: u64) -> OperationRequest {
    OperationRequest::new(
        "payment.create",
        "payments",
        "account-a",
        "intents",
        Some(32),
        None,
        epoch,
        None,
    )
    .expect("request")
}

fn deny(result: DispatchResult) -> (sovereign::enforcement::AuditRecord, EnforcementError) {
    match result {
        DispatchResult::Denied { audit, error } => (audit, error),
        DispatchResult::Allowed(_) => panic!("expected denial"),
    }
}

fn allow(result: DispatchResult) -> sovereign::enforcement::AuditRecord {
    match result {
        DispatchResult::Allowed(audit) => audit,
        DispatchResult::Denied { audit, error } => {
            panic!(
                "expected allow, got {error:?}, audit_reason={:?}",
                audit.reason()
            );
        }
    }
}

#[test]
fn absent_policy_denies_without_side_effects() {
    let gateway = EnforcementGateway::new();
    let registry = InstanceRegistry::new();
    let mut journal = SideEffectJournal::default();
    let (_, error) = deny(gateway.dispatch(&registry, FACTS, request(1), &mut journal));
    assert_eq!(error, EnforcementError::NoPolicyInstalled);
    assert_eq!(journal.external_effects(), 0);
}

#[test]
fn allowed_operations_dispatch_only_after_policy_allow() {
    let mut gateway = EnforcementGateway::new();
    gateway.install(compiled(), 1).expect("install");
    let digest = gateway.policy_digest().expect("digest").to_owned();
    let mut registry = InstanceRegistry::new();
    launched(&mut registry, digest.as_str());
    let mut journal = SideEffectJournal::default();
    let audit = allow(gateway.dispatch(&registry, FACTS, request(1), &mut journal));
    assert_eq!(audit.decision(), AuditDecision::Allow);
    assert_eq!(audit.outcome(), AuditOutcome::Dispatched);
    assert_eq!(journal.external_effects(), 1);
}

#[test]
fn policy_denial_leaves_journal_empty() {
    let compiled = compiled();
    let digest = compiled.digest().to_owned();
    let mut gateway = EnforcementGateway::new();
    gateway.install(compiled, 1).expect("install");
    let mut registry = InstanceRegistry::new();
    launched(&mut registry, digest.as_str());
    let mut journal = SideEffectJournal::default();
    let denied_request = OperationRequest::new(
        "payment.read",
        "payments",
        "account-a",
        "intents",
        Some(5000),
        None,
        1,
        None,
    )
    .expect("request");
    let (audit, error) = deny(gateway.dispatch(&registry, FACTS, denied_request, &mut journal));
    assert_eq!(error, EnforcementError::PolicyDenied);
    assert_eq!(audit.decision(), AuditDecision::Deny);
    assert_eq!(audit.outcome(), AuditOutcome::NoSideEffect);
    assert_eq!(journal.external_effects(), 0);
}

#[test]
fn missing_identity_stale_epoch_and_digest_mismatch_fail_closed() {
    let compiled = compiled();
    let digest = compiled.digest().to_owned();
    let mut gateway = EnforcementGateway::new();
    gateway.install(compiled, 2).expect("install");
    let mut registry = InstanceRegistry::new();
    let mut journal = SideEffectJournal::default();
    let (_, error) = deny(gateway.dispatch(&registry, FACTS, request(2), &mut journal));
    assert_eq!(error, EnforcementError::MissingIdentity);
    assert_eq!(journal.external_effects(), 0);

    launched(&mut registry, digest.as_str());
    let (_, error) = deny(gateway.dispatch(&registry, FACTS, request(1), &mut journal));
    assert_eq!(error, EnforcementError::StalePolicyEpoch);

    let wrong_facts = HostFacts {
        cid: 5,
        pid: 45,
        uid: 1000,
    };
    registry
        .launch(
            LaunchApproval::new(
                "payments",
                "artifact-sha256",
                "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
            )
            .expect("approval"),
            wrong_facts,
        )
        .expect("wrong digest instance");
    let (_, error) = deny(gateway.dispatch(&registry, wrong_facts, request(2), &mut journal));
    assert_eq!(error, EnforcementError::PolicyDigestMismatch);
}

#[test]
fn superseded_and_revoked_identities_never_dispatch() {
    let compiled = compiled();
    let digest = compiled.digest().to_owned();
    let mut gateway = EnforcementGateway::new();
    gateway.install(compiled, 1).expect("install");
    let mut registry = InstanceRegistry::new();
    launched(&mut registry, digest.as_str());
    registry
        .launch(
            LaunchApproval::new("payments", "artifact-sha256", digest.as_str()).expect("approval"),
            HostFacts {
                cid: 3,
                pid: 43,
                uid: 1000,
            },
        )
        .expect("supersede");
    // FACTS still map to the superseded generation.
    let mut journal = SideEffectJournal::default();
    let (_, error) = deny(gateway.dispatch(&registry, FACTS, request(1), &mut journal));
    assert_eq!(error, EnforcementError::SupersededIdentity);
    assert_eq!(journal.external_effects(), 0);

    let record = registry
        .launch(
            LaunchApproval::new("payments", "artifact-sha256", digest.as_str()).expect("approval"),
            HostFacts {
                cid: 4,
                pid: 44,
                uid: 1000,
            },
        )
        .expect("launch fresh");
    registry.revoke(record.instance_id()).expect("revoke");
    let (_, error) = deny(gateway.dispatch(
        &registry,
        HostFacts {
            cid: 4,
            pid: 44,
            uid: 1000,
        },
        request(1),
        &mut journal,
    ));
    assert_eq!(error, EnforcementError::RevokedIdentity);
}

#[test]
fn cross_workload_claims_fail_before_effects() {
    let compiled = compiled();
    let digest = compiled.digest().to_owned();
    let mut gateway = EnforcementGateway::new();
    gateway.install(compiled, 1).expect("install");
    let mut registry = InstanceRegistry::new();
    launched(&mut registry, digest.as_str());
    let mut journal = SideEffectJournal::default();
    let spoofed = OperationRequest::new(
        "payment.create",
        "payments",
        "account-a",
        "intents",
        Some(32),
        None,
        1,
        Some("billing".into()),
    )
    .expect("request");
    let (audit, error) = deny(gateway.dispatch(&registry, FACTS, spoofed, &mut journal));
    assert_eq!(error, EnforcementError::CrossWorkload);
    assert_eq!(audit.reason(), DenialClass::CrossWorkload);
    assert_eq!(journal.external_effects(), 0);
}

#[test]
fn broken_policy_and_evaluator_failure_fail_closed() {
    let graph = AuthorityGraph::of(&Manifest::parse(MANIFEST.as_bytes()).expect("manifest"));
    let compiled = CompiledPolicy::compile(&graph).expect("compile");
    let digest = compiled.digest().to_owned();
    let mut gateway = EnforcementGateway::new();
    gateway.install(compiled, 1).expect("install");
    let mut broken = EnforcementGateway::new();
    assert!(matches!(
        broken.install(CompiledPolicy::compile(&graph).expect("compile"), 0,),
        Err(EnforcementError::InvalidRequest)
    ));

    let mut registry = InstanceRegistry::new();
    launched(&mut registry, digest.as_str());
    let mut journal = SideEffectJournal::default();
    let bad_eval = OperationRequest::new(
        "not a valid cedar action",
        "payments",
        "account-a",
        "intents",
        Some(32),
        None,
        1,
        None,
    )
    .expect("request");
    let (_, error) = deny(gateway.dispatch(&registry, FACTS, bad_eval, &mut journal));
    assert_eq!(error, EnforcementError::EvaluatorFailure);
    assert_eq!(journal.external_effects(), 0);
}

#[test]
fn audit_records_are_redacted() {
    let compiled = compiled();
    let digest = compiled.digest().to_owned();
    let mut gateway = EnforcementGateway::new();
    gateway.install(compiled, 1).expect("install");
    let mut registry = InstanceRegistry::new();
    launched(&mut registry, digest.as_str());
    let mut journal = SideEffectJournal::default();
    let audit = allow(gateway.dispatch(&registry, FACTS, request(1), &mut journal));
    let summary = audit.redacted_summary();
    assert!(!summary.contains("credential"));
    assert!(!summary.contains("payload"));
    assert!(!summary.contains("secret"));
    assert!(summary.contains("principal=payments"));
    assert!(summary.contains(&format!("policy_digest={digest}")));
}

#[test]
fn denial_reasons_name_the_failure_class() {
    assert_eq!(
        EnforcementError::StalePolicyEpoch.to_string(),
        "the presented policy epoch is stale"
    );
    assert_eq!(
        EnforcementError::CrossWorkload.to_string(),
        "the guest claimed a different workload than the host-bound identity"
    );
    assert_eq!(
        EnforcementError::EvaluatorFailure.to_string(),
        "the policy evaluator failed closed"
    );
}
