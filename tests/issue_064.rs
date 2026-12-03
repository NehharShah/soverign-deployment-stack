#![forbid(unsafe_code)]
//! Acceptance tests for issue #65 / work item 064: SPIFFE/SPIRE
//! host-identity mapping — host instance facts map to a scoped SVID
//! under an explicit trust domain and federation; guest selector
//! spoof, wrong trust domain/bundle, stale SVID and broad Workload
//! API access all deny.

use sovereign::identity::{HostFacts, InstanceRegistry, LaunchApproval};
use sovereign::spiffe::{Federation, SpiffeError, SvidMapper, TrustDomain};

const ARTIFACT: &str = "sha256:3a1f00c2a5b32249abd43ad2bb2b77a1c9054b1d5d0e2a41b7f8ee7cbbdb0e11";
const POLICY: &str = "policy-digest-1";

fn facts_a() -> HostFacts {
    HostFacts {
        cid: 3,
        pid: 410,
        uid: 65534,
    }
}

fn facts_b() -> HostFacts {
    HostFacts {
        cid: 4,
        pid: 511,
        uid: 65534,
    }
}

fn registry() -> InstanceRegistry {
    let mut registry = InstanceRegistry::new();
    let approval = LaunchApproval::new("payments", ARTIFACT, POLICY).expect("approval");
    registry
        .launch(approval, facts_a())
        .expect("launched payments");
    registration_extra(&mut registry, "analytics", facts_b());
    registry
}

fn registration_extra(registry: &mut InstanceRegistry, principal: &str, facts: HostFacts) {
    let approval = LaunchApproval::new(principal, ARTIFACT, POLICY).expect("approval");
    registry.launch(approval, facts).expect("launched");
}

fn federation() -> Federation {
    let mut federation = Federation::new();
    federation
        .approve(
            TrustDomain::new("corp.example").expect("domain"),
            b"root-bytes-1",
        )
        .expect("federated");
    federation
}

fn mapper(registry: &InstanceRegistry) -> SvidMapper<'_> {
    SvidMapper::open(
        registry,
        facts_a(),
        TrustDomain::new("corp.example").expect("domain"),
        300,
    )
    .expect("mapper")
}

// ---------------------------------------------------------------------------
// Host facts map to a scoped SVID under an explicit federation.
// ---------------------------------------------------------------------------

#[test]
fn host_facts_map_to_a_scoped_svid_with_policy_claims() {
    let registry = registry();
    let mapper = mapper(&registry);
    let federation = federation();
    // The live host facts map to the scoped identity.
    let svid = mapper
        .map(facts_a(), &federation, 10)
        .expect("mapped identity");
    assert_eq!(
        svid.spiffe_id(),
        "spiffe://corp.example/workloads/0",
        "the SPIFFE ID derives from the host record"
    );
    assert_eq!(svid.principal(), "payments");
    assert_eq!(svid.instance_id(), 0);
    assert_eq!(svid.generation(), 1);
    // The policy-digest claim borders identity from policy: identity
    // does NOT grant the policy authority.
    assert_eq!(svid.policy_digest_claim(), POLICY);
    // The identity verifies against the federation registry with the
    // approved bundle root.
    svid.verify_federation(
        &TrustDomain::new("corp.example").expect("domain"),
        &federation,
        b"root-bytes-1",
    )
    .expect("federation verified");
    // In-window use succeeds.
    svid.use_at(299).expect("in-window");
    // Both workloads map on the same federation with the same domain.
    let second = SvidMapper::open(
        &registry,
        facts_b(),
        TrustDomain::new("corp.example").expect("domain"),
        300,
    )
    .expect("second mapper");
    let svid_b = second.map(facts_b(), &federation, 10).expect("mapped b");
    assert_eq!(svid_b.spiffe_id(), "spiffe://corp.example/workloads/1");
    assert_eq!(svid_b.principal(), "analytics");
}

#[test]
fn guest_selector_spoof_and_cross_workload_access_deny() {
    let registry = registry();
    let mapper = mapper(&registry);
    let federation = federation();
    // A spoofed selector: the guest presents OTHER host facts to get
    // analytics's identity through payments's mapper — refused in the
    // named class, and analytics's identity never crosses.
    assert_eq!(
        mapper.map(facts_b(), &federation, 10),
        Err(SpiffeError::CrossWorkloadDenied)
    );
    // Spoofed mutated facts (a guest rerolling its PID): the same
    // class; the host unchanged record never maps.
    let mutated = HostFacts {
        cid: 3,
        pid: 411,
        uid: 65534,
    };
    assert_eq!(
        mapper.map(mutated, &federation, 10),
        Err(SpiffeError::CrossWorkloadDenied)
    );
    // An unrelated mapper cannot serve payments's facts either.
    let second = SvidMapper::open(
        &registry,
        facts_b(),
        TrustDomain::new("corp.example").expect("domain"),
        300,
    )
    .expect("mapper b");
    assert_eq!(
        second.map(facts_a(), &federation, 10),
        Err(SpiffeError::CrossWorkloadDenied)
    );
}

#[test]
fn prefix_nested_domains_cannot_verify_as_each_other() {
    // The fresh-review HIGH: two federated domains can be prefix-nested
    // ("corp" and "corp.example"); a bare prefix check verified a
    // "corp.example" SVID as domain "corp" when "corp"'s root was
    // presented. The path-separator requirement closes it.
    let registry = registry();
    let mut federation = Federation::new();
    federation
        .approve(TrustDomain::new("corp.example").expect("d1"), b"root-ex-1")
        .expect("federated ex");
    federation
        .approve(TrustDomain::new("corp").expect("d2"), b"root-corp-1")
        .expect("federated corp");
    let mapper = SvidMapper::open(
        &registry,
        facts_a(),
        TrustDomain::new("corp.example").expect("domain"),
        300,
    )
    .expect("mapper");
    let svid = mapper
        .map(facts_a(), &federation, 10)
        .expect("mapped under corp.example");
    // The "corp.example" SVID is NOT a "corp" identity even with
    // "corp"'s own approved root.
    assert_eq!(
        svid.verify_federation(
            &TrustDomain::new("corp").expect("domain"),
            &federation,
            b"root-corp-1",
        ),
        Err(SpiffeError::TrustDomainDenied)
    );
    // The correct domain/root still verifies.
    svid.verify_federation(
        &TrustDomain::new("corp.example").expect("domain"),
        &federation,
        b"root-ex-1",
    )
    .expect("correct verification");
}

#[test]
fn wrong_trust_domain_and_bundle_deny() {
    let registry = registry();
    // An ufederated domain accepts no mapper output path.
    let mut federation = federation();
    federation
        .approve(
            TrustDomain::new("other.example").expect("domain"),
            b"other-root",
        )
        .expect("federated other");
    let svid = mapper(&registry)
        .map(facts_a(), &federation, 10)
        .expect("mapped over a federated base");
    // Wrong domain in the verification: the identity's prefix does not
    // match, and the domain lookup refuses.
    assert_eq!(
        svid.verify_federation(
            &TrustDomain::new("evil.example").expect("domain"),
            &federation,
            b"root-bytes-1",
        ),
        Err(SpiffeError::TrustDomainDenied)
    );
    // The right domain with the WRONG bundle root refuses.
    assert_eq!(
        svid.verify_federation(
            &TrustDomain::new("corp.example").expect("domain"),
            &federation,
            b"attacker-root",
        ),
        Err(SpiffeError::BundleRootDenied)
    );
    // A domain that was never federated refuses outright.
    assert_eq!(
        svid.verify_federation(
            &TrustDomain::new("unfederated.example").expect("domain"),
            &federation,
            b"root-bytes-1",
        ),
        Err(SpiffeError::TrustDomainDenied)
    );
    // A previously-federated domain revoked... not supported: the
    // federation registry is approve-only (no downgrade path).
    assert_eq!(federation.count(), 2);
    // A mapper for an unfederated domain refuses to map at all.
    let unfederated = SvidMapper::open(
        &registry,
        facts_a(),
        TrustDomain::new("nowhere.example").expect("domain"),
        300,
    )
    .expect("mapper opens; mapping is the gate");
    assert_eq!(
        unfederated.map(facts_a(), &federation, 10),
        Err(SpiffeError::TrustDomainDenied)
    );
}

#[test]
fn stale_svids_deny_and_revoked_facts_stop_mapping() {
    let mut registry = registry();
    let mapper = mapper(&registry);
    let federation = federation();
    // Stale identity: past the bound, EVERY use refuses; re-mapping
    // with fresh facts is the only path forward.
    let svid = mapper.map(facts_a(), &federation, 10).expect("mapped");
    svid.use_at(300).expect("the bound tick is INCLUSIVE");
    assert_eq!(svid.use_at(301), Err(SpiffeError::StaleSvidDenied));
    assert_eq!(
        mapper.map(facts_a(), &federation, 301),
        Err(SpiffeError::StaleSvidDenied)
    );
    // Revoked host facts refuse to open ANY new mapper.
    registry.revoke(0).expect("revoke");
    assert_eq!(
        SvidMapper::open(
            &registry,
            facts_a(),
            TrustDomain::new("corp.example").expect("domain"),
            300,
        ),
        Err(SpiffeError::HostFactsDenied)
    );
    // A mapper holds an immutable registry borrow while alive, so the
    // registry CANNOT be revoked under it (the compiler enforces the
    // serialization); every map() call still re-authorizes the facts
    // live, so a mapper created before any revocation verifies against
    // the current state on each call.
    let fresh = SvidMapper::open(
        &registry,
        facts_b(),
        TrustDomain::new("corp.example").expect("domain"),
        300,
    )
    .expect("the other workload's facts still map");
    let others = fresh.map(facts_b(), &federation, 10).expect("mapped");
    assert_eq!(others.instance_id(), 1);
}

#[test]
fn malformed_identity_surfaces_refuse() {
    // Trust-domain shapes: empty, wildcards, scheme-embedded,
    // non-identity characters, leading dots.
    for domain in [
        "",
        "*.example",
        "corp.example//x",
        "corp_example!",
        ".example",
        "-example",
    ] {
        assert!(
            TrustDomain::new(domain).is_err(),
            "domain {domain:?} must refuse"
        );
    }
    // Zero validity.
    let registry = registry();
    assert!(
        SvidMapper::open(
            &registry,
            facts_a(),
            TrustDomain::new("corp.example").expect("domain"),
            0,
        )
        .is_err()
    );
    // Empty bundle roots refuse.
    assert!(
        Federation::new()
            .approve(TrustDomain::new("corp.example").expect("domain"), b"")
            .is_err()
    );
    // Duplicate federation entries refuse.
    let mut federation = federation();
    assert!(
        federation
            .approve(TrustDomain::new("corp.example").expect("domain"), b"second")
            .is_err()
    );
}
