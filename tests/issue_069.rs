#![forbid(unsafe_code)]
//! Acceptance tests for issue #64 / work item 069: the WireGuard /
//! native-VPC alternative provider — the SAME approved operation works
//! without Tailscale, actual network scopes are COMPARED for parity,
//! and a provider replacement cannot silently widen CIDRs, expose node
//! management or alter semantic authorization (INV-012: a network-only
//! adapter must not widen while being reported as equivalent — the
//! require_parity/widening refusals below are that invariant's
//! enforcement).

use sovereign::tailscale::{
    AclEvidence, HostScopes, HostTailscaleRoute, PrivateService, TailnetPolicy,
};
use sovereign::vpcroute::{EndpointAttempt, HostVpcRoute, VpcRouteError};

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

// ---------------------------------------------------------------------------
// Parity: the SAME approved operation works through BOTH providers,
// with identical records for destination, scopes and digest.
// ---------------------------------------------------------------------------

#[test]
fn the_same_approved_operation_works_through_both_providers() {
    // The Tailscale-class route (068) and the VPC route (069) are
    // approved from the SAME policy objects.
    let policy = policy();
    let mut tailscale_route = HostTailscaleRoute::enable(
        &policy,
        AclEvidence::new("acl-2026-12", 300).expect("evidence"),
    );
    let mut vpc_route = HostVpcRoute::enable(
        &policy,
        "native-vpc",
        &AclEvidence::new("endpoint-acl-2026-12", 300).expect("evidence"),
    )
    .expect("vpc route");
    // Parity: destination, scopes and digest are independent equality
    // facts that all hold.
    assert_eq!(vpc_route.parity_with(&policy), (true, true, true));
    assert_eq!(vpc_route.policy_digest(), tailscale_route_policy_digest());
    // The approved operation is attempted through BOTH providers in the
    // same window: both reach exactly the approved destination.
    tailscale_route
        .attempt(&service(), 10)
        .expect("tailscale route reaches it");
    vpc_route
        .attempt(
            &EndpointAttempt::new("10.77.4.10", 5432).expect("attempt"),
            20,
        )
        .expect("vpc route reaches it");
    // The scope surface is the SAME claims: neither provider minted a
    // management surface beyond the approval.
    assert_eq!(vpc_route.scopes().claims(), policy.scopes().claims());
    assert_eq!(vpc_route.service().host(), "10.77.4.10");
    assert_eq!(vpc_route.service().port(), 5432);
    // The two records state the same discipline for different providers.
    let record = vpc_route.run_record();
    assert!(record.starts_with("status: DECLARED\n"));
    assert!(record.contains("provider: native-vpc (verbatim tag)"));
    assert!(record.contains("alternative-provider-same-authority-limits"));
    assert!(record.contains("no-public-fallback-surface"));
}

fn tailscale_route_policy_digest() -> &'static str {
    // The digest is derived from the same policy content; re-derive it
    // through a fresh approval of the same content.
    Box::leak(policy().policy_digest().to_string().into_boxed_str())
}

#[test]
fn vpc_route_policy_digest_matches_the_approved_policy() {
    let policy = policy();
    let route = HostVpcRoute::enable(
        &policy,
        "native-vpc",
        &AclEvidence::new("endpoint-acl", 100).expect("evidence"),
    )
    .expect("route");
    assert_eq!(route.policy_digest(), policy.policy_digest());
}

// ---------------------------------------------------------------------------
// A provider replacement cannot silently widen CIDRs, expose node
// management or alter semantic authorization.
// ---------------------------------------------------------------------------

#[test]
fn cidr_widening_and_management_exposure_refuse() {
    let policy = policy();
    let mut route = HostVpcRoute::enable(
        &policy,
        "native-vpc",
        &AclEvidence::new("endpoint-acl", 300).expect("evidence"),
    )
    .expect("route");
    // Same /24 neighborhood, different host or port: the widening
    // discriminator names it.
    for (host, port) in [
        ("10.77.4.11", 5432), // a neighbor host
        ("10.77.4.99", 5432), // another neighbor host
        ("10.77.4.10", 22),   // the approved host, another port
    ] {
        let request = EndpointAttempt::new(host, port).expect("request");
        assert_eq!(
            route.attempt(&request, 10),
            Err(VpcRouteError::CidrWideningDenied),
            "({host}, {port}) must refuse as a widening"
        );
    }
    // A completely different destination (outside the neighborhood):
    // the foreign class.
    for (host, port) in [("169.254.169.254", 80), ("10.77.5.1", 5432)] {
        let request = EndpointAttempt::new(host, port).expect("request");
        assert_eq!(
            route.attempt(&request, 10),
            Err(VpcRouteError::ForeignServiceDenied),
            "({host}, {port}) must refuse as foreign"
        );
    }
    // Node management: the other provider's scopes are the SAME
    // reviewed claims; the ENFORCING comparison (require_parity)
    // refuses drift, and no API exists to mint a wider management
    // claim through a replacement (compile-fail gate on forged route
    // fields).
    route
        .require_parity(&policy)
        .expect("parity holds for the true policy");
    let drifted_policy = TailnetPolicy::approve(
        PrivateService::new("payments-postgres", "10.77.4.10", 5432).expect("s"),
        HostScopes::new(vec![(
            "management".to_owned(),
            "host-node-metrics-wider".to_owned(),
        )])
        .expect("scopes"),
    );
    assert_eq!(
        route.require_parity(&drifted_policy),
        Err(VpcRouteError::PolicyDriftDenied),
        "a drifted policy refuses the enforcing comparison"
    );
    // Semantic authorization drift: a cross-provider renewal with a
    // different policy digest refuses.
    let drifted = TailnetPolicy::approve(
        PrivateService::new("payments-postgres", "10.77.4.10", 5433).expect("s"),
        scopes(),
    );
    assert_eq!(
        route.renew(
            &drifted,
            &AclEvidence::new("endpoint-acl-2", 400).expect("evidence"),
        ),
        Err(VpcRouteError::PolicyDriftDenied),
    );
}

// ---------------------------------------------------------------------------
// Endpoint-ACL outage fails closed; renewal needs the same policy and
// a strictly forward bound.
// ---------------------------------------------------------------------------

#[test]
fn acl_outage_fails_closed_and_renewal_is_monotonic() {
    let policy = policy();
    let mut route = HostVpcRoute::enable(
        &policy,
        "native-vpc",
        &AclEvidence::new("endpoint-acl", 200).expect("evidence"),
    )
    .expect("route");
    route
        .attempt(&EndpointAttempt::new("10.77.4.10", 5432).expect("a"), 150)
        .expect("in-window");
    assert_eq!(
        route.attempt(&EndpointAttempt::new("10.77.4.10", 5432).expect("a"), 200),
        Err(VpcRouteError::RouteAuthorityExpired),
        "at the bound the evidence is expired"
    );
    // After expiry everything refuses — including the approved
    // destination; no fallback exists.
    for tick in [201, 500] {
        assert_eq!(
            route.attempt(&EndpointAttempt::new("10.77.4.10", 5432).expect("a"), tick),
            Err(VpcRouteError::RouteAuthorityExpired)
        );
    }
    // A replacement provider cannot shrink the window either: renewal
    // is strictly forward.
    assert_eq!(
        route.renew(
            &policy,
            &AclEvidence::new("endpoint-acl-shorter", 100).expect("evidence"),
        ),
        Err(VpcRouteError::MalformedSurface)
    );
    // A same-bound renewal refuses too.
    assert_eq!(
        route.renew(
            &policy,
            &AclEvidence::new("endpoint-acl-same", 200).expect("evidence"),
        ),
        Err(VpcRouteError::MalformedSurface)
    );
    // Fresh, forward evidence renews and the route works again.
    route
        .renew(
            &policy,
            &AclEvidence::new("endpoint-acl-new", 900).expect("evidence"),
        )
        .expect("renewal");
    route
        .attempt(&EndpointAttempt::new("10.77.4.10", 5432).expect("a"), 500)
        .expect("renewed route works");
    let (attempts, allowed) = route.accounting();
    assert_eq!((attempts, allowed), (5, 2));
}

// ---------------------------------------------------------------------------
// Structural malformations refuse.
// ---------------------------------------------------------------------------

#[test]
fn malformed_route_surfaces_refuse() {
    let policy = policy();
    // Provider tags: empty, over-bound, wildcards.
    assert!(HostVpcRoute::enable(&policy, "", &AclEvidence::new("a", 10).expect("e")).is_err());
    let long_tag = "x".repeat(65);
    assert!(
        HostVpcRoute::enable(
            &policy,
            long_tag.as_str(),
            &AclEvidence::new("a", 10).expect("e")
        )
        .is_err()
    );
    assert!(HostVpcRoute::enable(&policy, "*", &AclEvidence::new("a", 10).expect("e")).is_err());
    // Endpoint attempts: empty hosts, wildcard hosts, zero ports.
    for (host, port) in [("", 443), ("*", 443), ("host", 0)] {
        assert!(
            EndpointAttempt::new(host, port).is_err(),
            "endpoint ({host:?}, {port}) must refuse"
        );
    }
}
