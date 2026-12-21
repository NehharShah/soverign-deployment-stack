#![forbid(unsafe_code)]
//! Acceptance tests for issue #67 / work item 063: the provider
//! semantic architecture derived from the two concrete connectivity
//! implementations plus the identity/telemetry use cases — a minimal
//! core (three facts), no provider-specific vocabulary, and no weaker
//! adapter treated as equivalent.

use sovereign::provider::{ConnectivityFacts, FACTS_VOCABULARY, ProviderError};
use sovereign::tailscale::{
    AclEvidence, HostScopes, HostTailscaleRoute, PrivateService, TailnetPolicy,
};
use sovereign::vpcroute::HostVpcRoute;

fn service() -> PrivateService {
    PrivateService::new("payments-postgres", "10.77.4.10", 5432).expect("service")
}

fn scopes() -> HostScopes {
    HostScopes::new(vec![
        ("management".to_owned(), "host-node-metrics".to_owned()),
        ("ingress".to_owned(), "gateway-terminated".to_owned()),
    ])
    .expect("scopes")
}

fn policy() -> TailnetPolicy {
    TailnetPolicy::approve(service(), scopes())
}

fn tailscale_route() -> HostTailscaleRoute {
    HostTailscaleRoute::enable(&policy(), AclEvidence::new("acl", 300).expect("evidence"))
}

fn vpc_route() -> HostVpcRoute {
    HostVpcRoute::enable(
        &policy(),
        "native-vpc",
        &AclEvidence::new("endpoint-acl", 300).expect("evidence"),
    )
    .expect("route")
}

// ---------------------------------------------------------------------------
// Both concrete adapters state the SAME core facts, and equivalence
// holds by digest + destination + scopes.
// ---------------------------------------------------------------------------

#[test]
fn both_connectivity_adapters_state_equivalent_core_facts() {
    // The 068 adapter states its facts through the core.
    let tailscale_facts = ConnectivityFacts::from_policy(&policy());
    assert_eq!(tailscale_facts.approved_destination(), ("10.77.4.10", 5432));
    assert_eq!(tailscale_facts.host_scopes().len(), 2);
    // The 069 adapter states the SAME facts (bound to the same policy).
    let vpc_facts = ConnectivityFacts::from_route(&vpc_route());
    assert_eq!(vpc_facts, tailscale_facts);
    assert_eq!(
        vpc_facts.approval_digest(),
        tailscale_facts.approval_digest()
    );
    // Equivalence between the two CONCRETE providers: exactly what the
    // core can require, and it holds.
    ConnectivityFacts::require_equivalence(&tailscale_facts, &vpc_facts)
        .expect("the concrete adapters are equivalent");
    // The 068 route's live record does not participate in the core
    // statement (the core facts are the shared semantic set, not the
    // per-attempt accounting).
    assert!(tailscale_route().attempt(&service(), 10).is_ok());
    let again = tailscale_route();
    let mut _unused = again;
    // Re-derive after attempts: unchanged core facts (the digest is
    // the configuration identity, not a runtime counter).
    assert_eq!(ConnectivityFacts::from_policy(&policy()), tailscale_facts);
}

// ---------------------------------------------------------------------------
// No provider-specific vocabulary in the core; no weaker adapter
// treated as equivalent.
// ---------------------------------------------------------------------------

#[test]
fn the_core_vocabulary_stays_minimal_and_non_provider_specific() {
    // EXACTLY three facts in the core, and none of them names a
    // provider's own vocabulary (tailnet/VPC/WireGuard).
    assert_eq!(
        FACTS_VOCABULARY,
        ["approved-destination", "host-scopes", "approval-digest"]
    );
    for vocabulary in FACTS_VOCABULARY {
        for prohibited in ["tailscale", "tailnet", "vpc", "wireguard", "spire", "otlp"] {
            assert!(
                !vocabulary.contains(prohibited),
                "core vocabulary {vocabulary} must not carry provider vocabulary {prohibited}"
            );
        }
    }
    // The coverage note carries the provider-neutral hierarchy instead.
    let coverage = ConnectivityFacts::state(
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "10.77.4.10",
        5432,
        Vec::new(),
    )
    .expect("stated facts")
    .coverage();
    assert!(coverage.contains("no-generic-trait:concrete-adapters-only"));
    assert!(coverage.contains("identity:host-derived-non-authoritative"));
    assert!(coverage.contains("telemetry:bounded-configured-channel"));
    assert!(coverage.contains("equivalence-by-approval-digest-and-exact-facts"));
}

#[test]
fn a_weaker_adapter_is_never_treated_as_equivalent() {
    let approved = ConnectivityFacts::from_policy(&policy());
    // (1) A REAL-second-provider case with the same content:
    // equivalent.
    assert!(
        ConnectivityFacts::require_equivalence(
            &approved,
            &ConnectivityFacts::from_route(&vpc_route())
        )
        .is_ok()
    );
    // (2) A WEAKER adapter: one management claim removed. The digest
    // also changes (the digest binds the content — an adapter that
    // states a sub-scope set materializes as different facts), and so
    // does the scope map: refusal on the exact comparison, never
    // "close enough".
    let weaker = ConnectivityFacts::state(
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "10.77.4.10",
        5432,
        vec![("ingress".to_owned(), "gateway-terminated".to_owned())],
    )
    .expect("weaker statement");
    assert_eq!(
        ConnectivityFacts::require_equivalence(&approved, &weaker),
        Err(ProviderError::AdapterEquivalenceDenied),
        "the scopes-subset adapter is not equivalent"
    );
    // (3) A WIDENED adapter: a second approved destination's peer set
    // (an extra scope claim counts as widened management exposure).
    let widened = ConnectivityFacts::state(
        "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        "10.77.4.10",
        5432,
        vec![
            ("management".to_owned(), "host-node-metrics".to_owned()),
            ("ingress".to_owned(), "gateway-terminated".to_owned()),
            ("telemetry".to_owned(), "full-metrics".to_owned()),
        ],
    )
    .expect("widened statement");
    assert_eq!(
        ConnectivityFacts::require_equivalence(&approved, &widened),
        Err(ProviderError::AdapterEquivalenceDenied)
    );
    // (4) A different digest with identical text scopes: STILL denied
    // (text-only similarity is never equivalence — the digest is the
    // arbiter).
    let same_text_different_digest = ConnectivityFacts::state(
        "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
        "10.77.4.10",
        5432,
        vec![
            ("management".to_owned(), "host-node-metrics".to_owned()),
            ("ingress".to_owned(), "gateway-terminated".to_owned()),
        ],
    )
    .expect("same-text statement");
    // Note: this has a DESTINATION equal to the approved one but a
    // DIFFERENT content set approved behind it — the digest knows.
    assert_ne!(
        same_text_different_digest.approval_digest(),
        approved.approval_digest()
    );
    assert_eq!(
        ConnectivityFacts::require_equivalence(&approved, &same_text_different_digest),
        Err(ProviderError::AdapterEquivalenceDenied)
    );
    // (6) Same digest, same destination, DIFFERENT scopes: the exact
    // scope comparison must carry the denial on its own (the
    // fresh-review HIGH: case (2) was denied by the digest alone, so
    // the scope branch was untested).
    let same_digest_different_scopes = ConnectivityFacts::state(
        approved.approval_digest(),
        "10.77.4.10",
        5432,
        vec![("management".to_owned(), "host-node-metrics".to_owned())],
    )
    .expect("stated facts");
    assert_eq!(
        ConnectivityFacts::require_equivalence(&approved, &same_digest_different_scopes),
        Err(ProviderError::AdapterEquivalenceDenied),
        "same digest+destination with different scopes refuses on the EXACT scope compare"
    );
    // (5) A destination drift on the concrete enable path: the concrete
    // enable path binds digest, destination and scopes from ONE policy,
    // so a drifted destination is a different surface — refused.
    let drifted = ConnectivityFacts::state(
        approved.approval_digest(),
        "10.77.5.10",
        5432,
        vec![
            ("management".to_owned(), "host-node-metrics".to_owned()),
            ("ingress".to_owned(), "gateway-terminated".to_owned()),
        ],
    )
    .expect("drifted statement");
    assert_eq!(
        ConnectivityFacts::require_equivalence(&approved, &drifted),
        Err(ProviderError::AdapterEquivalenceDenied)
    );
}

#[test]
fn malformed_provider_surfaces_refuse() {
    // A digest that does not look like the approved-configuration
    // digest the concrete layers derive (64 hex).
    for digest in [
        "policy-digest-1",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaZ",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ] {
        assert!(
            ConnectivityFacts::state(digest, "10.77.4.10", 5432, Vec::new()).is_err(),
            "digest {digest:?} must refuse"
        );
    }
    // Wildcard and malformed destination hosts (the core keeps the
    // semantic shape).
    assert!(
        ConnectivityFacts::state(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "10.77.4.0/24",
            5432,
            Vec::new(),
        )
        .is_err()
    );
    assert!(
        ConnectivityFacts::state(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "*",
            5432,
            Vec::new(),
        )
        .is_err()
    );
    // Zero port.
    assert!(
        ConnectivityFacts::state(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "10.77.4.10",
            0,
            Vec::new(),
        )
        .is_err()
    );
    // Wildcard content and control bytes in scope VALUES refuse too
    // (validation parity with the concrete scope layer).
    assert!(
        ConnectivityFacts::state(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "10.77.4.10",
            5432,
            vec![("ingress".to_owned(), "gateway-*\nsecond-line".to_owned())],
        )
        .is_err()
    );
    // Wildcard and duplicate scope claims refuse.
    assert!(
        ConnectivityFacts::state(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "10.77.4.10",
            5432,
            vec![("*".to_owned(), "x".to_owned())],
        )
        .is_err()
    );
    assert!(
        ConnectivityFacts::state(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "10.77.4.10",
            5432,
            vec![
                ("a".to_owned(), "x".to_owned()),
                ("a".to_owned(), "y".to_owned()),
            ],
        )
        .is_err()
    );
}
