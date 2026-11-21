#![forbid(unsafe_code)]
//! Acceptance tests for issue #23: workload identity derives from approved host
//! facts and generation. A spoofed guest ID has no code path, endpoint
//! substitution, stale generations, reused CIDs and revoked instances all
//! deny, one workload has at most one active generation, and denials name the
//! reason (INV-005/010/013).

use sovereign::identity::{HostFacts, IdentityError, InstanceRegistry, LaunchApproval};

fn approval(principal: &str) -> LaunchApproval {
    LaunchApproval::new(principal, "artifact-sha256", "policy-sha256").expect("valid approval")
}

fn facts(cid: u32, pid: u32) -> HostFacts {
    HostFacts {
        cid,
        pid,
        uid: 65534,
    }
}

#[test]
fn a_registered_instance_authorizes_from_its_facts() {
    let mut registry = InstanceRegistry::new();
    let record = registry
        .launch(approval("payments"), facts(3, 100))
        .expect("launch");
    assert_eq!(record.principal(), "payments");
    assert_eq!(record.generation(), 1);
    assert_eq!(record.artifact_digest(), "artifact-sha256");
    assert_eq!(record.policy_digest(), "policy-sha256");
    let resolved = registry.authorize(facts(3, 100)).expect("authorize");
    assert_eq!(resolved, &record, "facts resolved to a different record");
}

#[test]
fn a_spoofed_guest_id_has_no_code_path() {
    // The hostile scenario: the guest running under alpha's facts (cid 7)
    // wants beta's permissions. Identity is derived: authorize consumes
    // facts only, so the "claim" is that facts(7, ...) could ever resolve
    // to beta — it cannot, structurally and empirically.
    let mut registry = InstanceRegistry::new();
    let alpha = registry
        .launch(approval("alpha"), facts(7, 200))
        .expect("launch");
    let beta = registry
        .launch(approval("beta"), facts(8, 300))
        .expect("launch");
    // Exact fact tuples resolve only to their own instance; there is no
    // name input to confuse, and mutated facts (a wrong PID) deny outright.
    assert_eq!(registry.authorize(facts(7, 200)).unwrap(), &alpha);
    assert_eq!(registry.authorize(facts(8, 300)).unwrap(), &beta);
    for unknown in [facts(7, 201), facts(8, 301), facts(9, 200)] {
        assert!(
            registry.authorize(unknown).is_err(),
            "mutated facts authorized"
        );
    }
    // Whatever the attacker "claims", alpha's facts resolve to alpha.
    assert_eq!(
        registry.authorize(facts(7, 200)).unwrap().principal(),
        "alpha"
    );
}

#[test]
fn a_second_launch_of_a_workload_supersedes_the_first() {
    // The stop-and-relaunch path: one workload, at most one active
    // generation. Relaunching must kill the previous instance's authority,
    // never leave both facts tuples authorized.
    let mut registry = InstanceRegistry::new();
    let first = registry
        .launch(approval("payments"), facts(3, 100))
        .expect("launch");
    let second = registry
        .launch(approval("payments"), facts(4, 500))
        .expect("relaunch");
    assert_eq!(second.generation(), 2, "generations advance on relaunch");
    assert_eq!(
        registry.authorize(facts(3, 100)),
        Err(IdentityError::SupersededInstance),
        "the compromised old instance stayed authorized after a relaunch"
    );
    assert_eq!(registry.authorize(facts(4, 500)).unwrap(), &second);
    // The old instance id is dead for lifecycle operations too.
    assert_eq!(
        registry.replace(first.instance_id(), approval("payments"), facts(5, 900)),
        Err(IdentityError::InstanceNotActive)
    );
    assert_eq!(
        registry.revoke(first.instance_id()),
        Err(IdentityError::InstanceNotActive)
    );
}

#[test]
fn endpoint_substitution_denies() {
    // A different host process (wrong PID) or a different UID cannot act as
    // the instance, even with the right CID.
    let mut registry = InstanceRegistry::new();
    registry
        .launch(approval("payments"), facts(3, 100))
        .expect("launch");
    assert_eq!(
        registry.authorize(facts(3, 101)),
        Err(IdentityError::UnknownInstance)
    );
    assert_eq!(
        registry.authorize(HostFacts {
            cid: 3,
            pid: 100,
            uid: 1000
        }),
        Err(IdentityError::UnknownInstance)
    );
}

#[test]
fn an_old_cid_reconnect_denies_after_replacement() {
    let mut registry = InstanceRegistry::new();
    let first = registry
        .launch(approval("payments"), facts(3, 100))
        .expect("launch");
    let second = registry
        .replace(first.instance_id(), approval("payments"), facts(4, 500))
        .expect("replacement");
    assert_eq!(second.generation(), 2);
    // Old facts can never authorize again, with the supersession named.
    assert_eq!(
        registry.authorize(facts(3, 100)),
        Err(IdentityError::SupersededInstance)
    );
    // The new generation does.
    assert_eq!(registry.authorize(facts(4, 500)).unwrap().generation(), 2);
}

#[test]
fn a_superseded_generation_denies_even_when_facts_still_match() {
    // Same-endpoint replacement: the new instance inherits the exact host
    // facts, so the OLD generation must deny through the old instance id —
    // the facts rebind to the new generation atomically.
    let mut registry = InstanceRegistry::new();
    let first = registry
        .launch(approval("payments"), facts(3, 100))
        .expect("launch");
    let second = registry
        .replace(first.instance_id(), approval("payments"), facts(3, 100))
        .expect("same-facts replacement");
    assert_eq!(second.generation(), 2);
    assert_eq!(registry.authorize(facts(3, 100)).unwrap(), &second);
    assert_eq!(
        registry.replace(first.instance_id(), approval("payments"), facts(5, 900)),
        Err(IdentityError::InstanceNotActive),
        "a superseded instance is not replaceable again"
    );
}

#[test]
fn superseded_facts_get_their_precise_denial_reason() {
    // After a replacement with NEW facts, the old facts stay reachable and
    // name the supersession, not a bare unknown-instance miss.
    let mut registry = InstanceRegistry::new();
    let first = registry
        .launch(approval("payments"), facts(3, 100))
        .expect("launch");
    registry
        .replace(first.instance_id(), approval("payments"), facts(4, 500))
        .expect("replacement");
    assert_eq!(
        registry.authorize(facts(3, 100)),
        Err(IdentityError::SupersededInstance)
    );
}

#[test]
fn facts_freed_by_supersession_can_be_rebound_by_a_new_launch() {
    // The collision exemption: a superseded record's facts are free for a
    // later launch, which rebinds the map and takes the next generation.
    let mut registry = InstanceRegistry::new();
    let first = registry
        .launch(approval("payments"), facts(3, 100))
        .expect("launch");
    registry
        .replace(first.instance_id(), approval("payments"), facts(4, 500))
        .expect("replacement");
    let reborn = registry
        .launch(approval("payments"), facts(3, 100))
        .expect("rebind");
    assert_eq!(reborn.generation(), 3);
    assert_eq!(registry.authorize(facts(3, 100)).unwrap(), &reborn);
    assert_eq!(
        registry.authorize(facts(4, 500)),
        Err(IdentityError::SupersededInstance),
        "the replacement's facts were silently killed by the rebind"
    );
}

#[test]
fn replace_after_revoke_is_refused_not_reviving() {
    // Revocation is permanent: replace must not treat a revoked record as a
    // replaceable target, which would revive its facts.
    let mut registry = InstanceRegistry::new();
    let record = registry
        .launch(approval("payments"), facts(3, 100))
        .expect("launch");
    registry.revoke(record.instance_id()).expect("revoke");
    assert_eq!(
        registry.replace(record.instance_id(), approval("payments"), facts(4, 500)),
        Err(IdentityError::InstanceNotActive)
    );
    assert_eq!(
        registry.authorize(facts(3, 100)),
        Err(IdentityError::RevokedInstance)
    );
    // A fresh launch after revocation binds cleanly and never resets generations.
    let fresh = registry
        .launch(approval("payments"), facts(4, 500))
        .expect("launch");
    assert_eq!(fresh.generation(), 2);
}

#[test]
fn cid_reuse_authorizes_only_the_new_instance() {
    // The host reuses CID 3 for a different workload's new instance. CID
    // alone is never authoritative: the old facts deny, the new facts allow.
    let mut registry = InstanceRegistry::new();
    let old = registry
        .launch(approval("payments"), facts(3, 100))
        .expect("launch");
    registry
        .launch(approval("billing"), facts(7, 800))
        .expect("launch");
    registry.revoke(old.instance_id()).expect("revoke");
    let reused = registry
        .launch(approval("billing"), facts(3, 900))
        .expect("cid reuse");
    assert_eq!(
        registry.authorize(facts(3, 100)),
        Err(IdentityError::RevokedInstance)
    );
    assert_eq!(registry.authorize(facts(3, 900)).unwrap(), &reused);
    assert_eq!(
        registry.authorize(facts(3, 900)).unwrap().principal(),
        "billing"
    );
}

#[test]
fn cross_instance_reconnect_never_authorizes_as_another_workload() {
    // beta's facts must never resolve to alpha's record and vice versa,
    // including under CID collisions: only exact fact tuples authorize, and
    // they authorize as their own workload.
    let mut registry = InstanceRegistry::new();
    let alpha = registry
        .launch(approval("alpha"), facts(3, 100))
        .expect("launch");
    let beta = registry
        .launch(approval("beta"), facts(3, 200))
        .expect("launch");
    let resolved = registry.authorize(facts(3, 200)).expect("beta's facts");
    assert_eq!(resolved, &beta);
    assert_ne!(resolved, &alpha);
    assert_eq!(registry.authorize(facts(3, 100)).unwrap(), &alpha);
}

#[test]
fn a_revoked_instance_denies_forever_with_its_reason_named() {
    let mut registry = InstanceRegistry::new();
    let record = registry
        .launch(approval("payments"), facts(3, 100))
        .expect("launch");
    registry.revoke(record.instance_id()).expect("revoke");
    assert_eq!(
        registry.authorize(facts(3, 100)),
        Err(IdentityError::RevokedInstance)
    );
    assert_eq!(
        registry.revoke(record.instance_id()),
        Err(IdentityError::InstanceNotActive),
        "revocation is idempotent as a failure"
    );
    // A fresh launch on the same facts after revocation binds cleanly, and
    // the workload's generation never goes backward: it takes the next one.
    let fresh = registry
        .launch(approval("payments"), facts(3, 100))
        .expect("fresh launch");
    assert_eq!(
        fresh.generation(),
        2,
        "generations never reset after revocation"
    );
    assert_eq!(registry.authorize(facts(3, 100)).unwrap(), &fresh);
}

#[test]
fn colliding_facts_refuse_launch() {
    // The host must never bind one endpoint's facts to two active instances;
    // refusing the launch fails closed instead of aliasing authority.
    let mut registry = InstanceRegistry::new();
    registry
        .launch(approval("alpha"), facts(3, 100))
        .expect("launch");
    assert_eq!(
        registry.launch(approval("beta"), facts(3, 100)),
        Err(IdentityError::FactsAlreadyBound)
    );
    // The same workload with a second endpoint also refuses.
    assert_eq!(
        registry.launch(approval("alpha"), facts(3, 100)),
        Err(IdentityError::FactsAlreadyBound)
    );
}

#[test]
fn replacement_cannot_change_the_workload_identity() {
    let mut registry = InstanceRegistry::new();
    let record = registry
        .launch(approval("alpha"), facts(3, 100))
        .expect("launch");
    assert_eq!(
        registry.replace(record.instance_id(), approval("beta"), facts(4, 500)),
        Err(IdentityError::PrincipalMismatch),
        "the cross-workload substitution path must carry its own reason"
    );
    // The original instance is untouched by the refused replacement.
    assert_eq!(registry.authorize(facts(3, 100)).unwrap(), &record);
}

#[test]
fn generations_are_monotonic_per_workload_only() {
    let mut registry = InstanceRegistry::new();
    let a1 = registry
        .launch(approval("alpha"), facts(3, 100))
        .expect("launch");
    let b1 = registry
        .launch(approval("beta"), facts(4, 200))
        .expect("launch");
    assert_eq!((a1.generation(), b1.generation()), (1, 1));
    let a2 = registry
        .replace(a1.instance_id(), approval("alpha"), facts(5, 300))
        .expect("r");
    let a3 = registry
        .replace(a2.instance_id(), approval("alpha"), facts(6, 400))
        .expect("r");
    assert_eq!(a3.generation(), 3);
    // beta's generation is independent.
    assert_eq!(registry.authorize(facts(4, 200)).unwrap().generation(), 1);
}

#[test]
fn approvals_are_validated_not_repaired() {
    for (principal, artifact, policy) in [
        ("", "a", "p"),
        ("x".repeat(129).as_str(), "a", "p"),
        ("payments", "", "p"),
        ("payments", "a", ""),
        (
            "x".repeat(129).as_str(),
            "y".repeat(129).as_str(),
            "z".repeat(129).as_str(),
        ),
    ] {
        assert!(
            LaunchApproval::new(principal, artifact, policy).is_err(),
            "accepted invalid approval"
        );
    }
    // The exact boundary is accepted, one past it is not.
    assert!(LaunchApproval::new("p".repeat(128), "a".repeat(128), "z".repeat(128)).is_ok());
}

#[test]
fn denial_reasons_name_the_failure_class() {
    for (error, expected) in [
        (
            IdentityError::InvalidApproval,
            "launch approval is structurally invalid",
        ),
        (IdentityError::UnknownInstance, "no instance is bound"),
        (IdentityError::SupersededInstance, "superseded generation"),
        (IdentityError::RevokedInstance, "revoked instance"),
        (IdentityError::NoSuchInstance, "nonexistent instance"),
        (IdentityError::InstanceNotActive, "no longer active"),
        (
            IdentityError::FactsAlreadyBound,
            "already bound to another active instance",
        ),
        (IdentityError::PrincipalMismatch, "different workload"),
    ] {
        assert!(
            error.to_string().contains(expected),
            "reason lost context: {error}"
        );
    }
}

#[test]
fn the_registry_is_deterministic_and_empty_safe() {
    let mut registry = InstanceRegistry::new();
    assert_eq!(registry, InstanceRegistry::new());
    assert_eq!(
        registry.authorize(facts(3, 100)),
        Err(IdentityError::UnknownInstance),
        "an empty registry denies every fact tuple"
    );
    let first = registry
        .launch(approval("alpha"), facts(3, 100))
        .expect("launch");
    let rebuilt = {
        let mut other = InstanceRegistry::new();
        other
            .launch(approval("alpha"), facts(3, 100))
            .expect("launch")
    };
    assert_eq!(
        first, rebuilt,
        "identical launches produce identical records"
    );
}
