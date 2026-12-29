#![forbid(unsafe_code)]
//! Acceptance tests for issue #54: artifact-to-instance evidence
//! binding — the TOCTOU gate. Launch happens only against a binding
//! whose verified digest, grant-approved digest and policy digest all
//! agree, with a recorded verification scope, consumed exactly once.
//! Mutable tag/layer substitution and build-controlled runtime grants
//! deny.

use sovereign::binding::{BindingError, BindingLedger, VerificationScope};
use sovereign::grant::{GrantRegistry, GrantRequest, GrantRequestInput};
use sovereign::oci::Digest;

const IDENTITY: &str = "eeddf1ceff6e6d41bba27de88f777ea49f37b2585cf67d95e5fd80f8b0888d94";
const ARTIFACT: &str = "sha256:3a1f00c2a5b32249abd43ad2bb2b77a1c9054b1d5d0e2a41b7f8ee7cbbdb0e11";
const OTHER: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
const NODE: &str = "node-1";

fn scope() -> VerificationScope {
    VerificationScope::bind([
        ("oci-digest-verification", "passed"),
        ("cosign-policy", "passed"),
        ("provenance-policy", "passed"),
        ("sbom-coverage", "scanner-emitted-only"),
    ])
    .expect("scope")
}

fn harness() -> (GrantRegistry, u64) {
    let mut registry = GrantRegistry::new();
    let request = GrantRequest::new(GrantRequestInput {
        principal: "workload-a",
        artifact_digest: ARTIFACT,
        policy_digest: "policy-sha256",
        schema_digest: "schema-sha256",
        adapter: "adapter-1.2.3",
        provider_account: "provider://account-a",
        credential_reference: "vault://secrets/payments",
        node: NODE,
        replica_ceiling: 2,
        budget_total: 100,
        identity_digest: IDENTITY,
    })
    .expect("request");
    let grant = registry.approve(request);
    (registry, grant.grant_id())
}

fn verified() -> Digest {
    Digest::parse(ARTIFACT).expect("digest")
}

#[test]
fn bind_launch_budget_exactly_once() {
    let (mut registry, grant_id) = harness();
    let mut ledger = BindingLedger::new();

    let binding = ledger
        .bind(&registry, grant_id, &verified(), &verified(), &scope())
        .expect("binding");
    assert_eq!(binding.digest().digest_string(), ARTIFACT);
    assert_eq!(ledger.live_count(), 1);

    let decision = ledger
        .launch(&mut registry, grant_id, &verified(), &scope())
        .expect("launch");
    assert_eq!(decision.grant_id(), grant_id);
    assert_eq!(decision.digest().digest_string(), ARTIFACT);

    assert_eq!(decision.scope().claims().len(), 4);
    assert_eq!(
        decision.scope().claims()[0],
        ("cosign-policy".to_owned(), "passed".to_owned())
    );
    assert_eq!(ledger.consumed_count(), 1);

    assert_eq!(
        ledger.launch(&mut registry, grant_id, &verified(), &scope()),
        Err(BindingError::BindingAlreadyConsumed)
    );
    assert_eq!(ledger.consumed_count(), 1, "the replay never re-charges");

    let (mut registry2, grant_id2) = harness();
    let mut ledger2 = BindingLedger::new();
    ledger2
        .bind(&registry2, grant_id2, &verified(), &verified(), &scope())
        .expect("binding");
    let fabricated =
        VerificationScope::bind([("cosign-policy", "passed-never-ran")]).expect("scope shape");
    assert_eq!(
        ledger2.launch(&mut registry2, grant_id2, &verified(), &fabricated),
        Err(BindingError::InvalidScope)
    );
    ledger2
        .launch(&mut registry2, grant_id2, &verified(), &scope())
        .expect("the recorded scope governs");

    assert_eq!(
        ledger2.bind(&registry2, grant_id2, &verified(), &verified(), &scope()),
        Err(BindingError::BindingAlreadyConsumed)
    );
    assert_eq!(
        ledger2.launch(&mut registry2, grant_id2, &verified(), &scope()),
        Err(BindingError::BindingAlreadyConsumed)
    );
}

#[test]
fn digest_mismatches_refuse_at_bind_and_never_bind() {
    let (mut registry, grant_id) = harness();
    let mut ledger = BindingLedger::new();

    let policy_digest = Digest::parse(OTHER).expect("policy digest");
    assert_eq!(
        ledger.bind(&registry, grant_id, &verified(), &policy_digest, &scope()),
        Err(BindingError::DigestMismatch)
    );

    let request = GrantRequest::new(GrantRequestInput {
        principal: "workload-b",
        artifact_digest: OTHER,
        policy_digest: "policy-sha256",
        schema_digest: "schema-sha256",
        adapter: "adapter-1.2.3",
        provider_account: "provider://account-a",
        credential_reference: "vault://secrets/payments",
        node: NODE,
        replica_ceiling: 1,
        budget_total: 100,
        identity_digest: IDENTITY,
    })
    .expect("request");
    let other_grant = registry.approve(request);
    assert_eq!(
        ledger.bind(
            &registry,
            other_grant.grant_id(),
            &verified(),
            &verified(),
            &scope()
        ),
        Err(BindingError::DigestMismatch)
    );

    assert_eq!(ledger.live_count(), 0);

    let (mut registry, grant_id) = harness();
    assert_eq!(
        ledger.launch(&mut registry, grant_id, &verified(), &scope()),
        Err(BindingError::MissingVerificationScope)
    );
}

#[test]
fn mutable_tag_reference_is_structurally_inexpressible() {
    for tag in ["latest", "registry/acme/payments:v1", ""] {
        assert!(
            Digest::parse(tag).is_err(),
            "mutable reference {tag:?} must refuse"
        );
    }

    let (registry, grant_id) = harness();
    let mut ledger = BindingLedger::new();
    let binding = ledger
        .bind(&registry, grant_id, &verified(), &verified(), &scope())
        .expect("binding");
    assert_eq!(binding.digest().digest_string(), ARTIFACT);
}

#[test]
fn revoked_and_stale_grants_deny_the_launch() {
    let (mut registry, grant_id) = harness();
    let mut ledger = BindingLedger::new();
    ledger
        .bind(&registry, grant_id, &verified(), &verified(), &scope())
        .expect("binding");

    registry.revoke(grant_id).expect("revoke");
    assert_eq!(
        ledger.launch(&mut registry, grant_id, &verified(), &scope()),
        Err(BindingError::GrantMismatch)
    );

    assert_eq!(ledger.live_count(), 1, "revocation does not itself consume");
    assert_eq!(
        ledger.launch(&mut registry, grant_id, &verified(), &scope()),
        Err(BindingError::GrantMismatch)
    );

    let (mut registry, grant_id) = harness();
    let mut ledger = BindingLedger::new();
    ledger
        .bind(&registry, grant_id, &verified(), &verified(), &scope())
        .expect("binding");
    registry.renew(grant_id, 100).expect("renew");
    assert_eq!(
        ledger.launch(&mut registry, grant_id, &verified(), &scope()),
        Err(BindingError::GrantMismatch)
    );
}

#[test]
fn verification_scopes_are_strict() {
    let empty = VerificationScope::bind(Vec::<(String, String)>::new()).expect("empty");
    let (mut registry, grant_id) = harness();
    let mut ledger = BindingLedger::new();
    assert_eq!(
        ledger.bind(&registry, grant_id, &verified(), &verified(), &empty),
        Err(BindingError::InvalidScope)
    );
    assert_eq!(
        ledger.launch(&mut registry, grant_id, &verified(), &empty),
        Err(BindingError::InvalidScope)
    );

    assert_eq!(
        VerificationScope::bind([("a", "x"), ("a", "y")]),
        Err(BindingError::InvalidScope)
    );

    for (name, outcome) in [("bad\rname", "ok"), ("ok", " unterminated"), ("", "x")] {
        assert!(VerificationScope::bind([(name, outcome)]).is_err());
    }

    let honest_gap = VerificationScope::bind([
        ("oci-digest-verification", "passed"),
        ("cosign-verification", "not-evaluated-in-this-round"),
    ])
    .expect("honest gap");
    assert_eq!(honest_gap.claims().len(), 2);
}
