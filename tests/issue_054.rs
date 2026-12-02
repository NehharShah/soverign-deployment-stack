#![forbid(unsafe_code)]
//! Acceptance tests for issue #54: artifact-to-instance evidence
//! binding — the TOCTOU gate. Launch happens only against a binding
//! whose verified digest, grant-approved digest and policy digest all
//! agree, with a recorded verification scope, consumed exactly once.
//! Mutable tag/layer substitution and build-controlled runtime grants
//! deny.

use sovereign::binding::{BindingError, BindingLedger, VerificationScope};
use sovereign::grant::{GrantRegistry, GrantRequest};
use sovereign::oci::Digest;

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
    let request = GrantRequest::new(
        "workload-a",
        ARTIFACT,
        "policy-sha256",
        "schema-sha256",
        "adapter-1.2.3",
        "provider://account-a",
        "vault://secrets/payments",
        NODE,
        2,   // replica ceiling
        100, // durable budget
    )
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
    // Bind: all three identities agree at one moment.
    let binding = ledger
        .bind(&registry, grant_id, &verified(), &verified(), &scope())
        .expect("binding");
    assert_eq!(binding.digest().digest_string(), ARTIFACT);
    assert_eq!(ledger.live_count(), 1);
    // Launch consumes the binding exactly once and charges the grant.
    let decision = ledger
        .launch(&mut registry, grant_id, &verified(), &scope())
        .expect("launch");
    assert_eq!(decision.grant_id(), grant_id);
    assert_eq!(decision.digest().digest_string(), ARTIFACT);
    // The scope travels verbatim on the decision (INV-014).
    assert_eq!(decision.scope().claims().len(), 4);
    assert_eq!(
        decision.scope().claims()[0],
        ("cosign-policy".to_owned(), "passed".to_owned())
    );
    assert_eq!(ledger.consumed_count(), 1);
    // Second launch from the same binding: the TOCTOU replay denies.
    assert_eq!(
        ledger.launch(&mut registry, grant_id, &verified(), &scope()),
        Err(BindingError::BindingAlreadyConsumed)
    );
    assert_eq!(ledger.consumed_count(), 1, "the replay never re-charges");
    // A launch whose scope differs from the recorded verification
    // scope refuses (the fresh-review evidence-substitution finding):
    // the governing scope is the one recorded at bind time.
    let (mut registry2, grant_id2) = harness();
    let mut ledger2 = BindingLedger::new();
    ledger2
        .bind(&registry2, grant_id2, &verified(), &verified(), &scope())
        .expect("binding");
    let fabricated = VerificationScope::bind([("cosign-policy", "passed-never-ran")])
        .expect("scope shape");
    assert_eq!(
        ledger2.launch(&mut registry2, grant_id2, &verified(), &fabricated),
        Err(BindingError::InvalidScope)
    );
    ledger2
        .launch(&mut registry2, grant_id2, &verified(), &scope())
        .expect("the recorded scope governs");
    // Re-bind after consumption refuses (the fresh-review pin).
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
    // The policy approves a DIFFERENT digest than was verified: the
    // build-controlled substitution case.
    let policy_digest = Digest::parse(OTHER).expect("policy digest");
    assert_eq!(
        ledger.bind(&registry, grant_id, &verified(), &policy_digest, &scope()),
        Err(BindingError::DigestMismatch)
    );
    // The grant names another artifact than was verified (a grant for a
    // different digest cannot fund a launch of this one).
    let request = GrantRequest::new(
        "workload-b",
        OTHER,
        "policy-sha256",
        "schema-sha256",
        "adapter-1.2.3",
        "provider://account-a",
        "vault://secrets/payments",
        NODE,
        1,
        100,
    )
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
    // Nothing bound in either case.
    assert_eq!(ledger.live_count(), 0);
    // And the unbound digest cannot launch (the stale-verification
    // shape).
    let (mut registry, grant_id) = harness();
    assert_eq!(
        ledger.launch(&mut registry, grant_id, &verified(), &scope()),
        Err(BindingError::MissingVerificationScope)
    );
}

#[test]
fn mutable_tag_reference_is_structurally_inexpressible() {
    // The binding API takes `oci::Digest` only; mutable references
    // (tags) refuse at that gateway, so the tag-drift class cannot even
    // reach the ledger.
    for tag in ["latest", "registry/acme/payments:v1", ""] {
        assert!(
            Digest::parse(tag).is_err(),
            "mutable reference {tag:?} must refuse"
        );
    }
    // Layer substitution: the #50 store refuses bytes whose digest
    // differs from the reference (pinned in #50's suite; here the same
    // gateway is exercised through binding's Digest API).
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
    // Revocation after binding: the launch refuses (the binding alone
    // grants nothing — the grant lifecycle rules remain the source).
    registry.revoke(grant_id).expect("revoke");
    assert_eq!(
        ledger.launch(&mut registry, grant_id, &verified(), &scope()),
        Err(BindingError::GrantMismatch)
    );
    // Revoked grant's binding stays consumed-inert: no resurrection.
    assert_eq!(ledger.live_count(), 1, "revocation does not itself consume");
    assert_eq!(
        ledger.launch(&mut registry, grant_id, &verified(), &scope()),
        Err(BindingError::GrantMismatch)
    );

    // Stale epoch: bind under epoch N, renew the grant, then launch —
    // the binding's epoch does not follow the renewal, so the launch
    // denies and a fresh binding (fresh verification) is required.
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
    // Empty scope: cannot bind, cannot launch.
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
    // Duplicate claim names refuse.
    assert_eq!(
        VerificationScope::bind([("a", "x"), ("a", "y")]),
        Err(BindingError::InvalidScope)
    );
    // Control bytes and padding refuse.
    for (name, outcome) in [("bad\rname", "ok"), ("ok", " unterminated"), ("", "x")] {
        assert!(VerificationScope::bind([(name, outcome)]).is_err());
    }
    // Gaps are honest labels, not omissions: a scope may record a
    // not-evaluated claim and still bind.
    let honest_gap = VerificationScope::bind([
        ("oci-digest-verification", "passed"),
        ("cosign-verification", "not-evaluated-in-this-round"),
    ])
    .expect("honest gap");
    assert_eq!(honest_gap.claims().len(), 2);
}
