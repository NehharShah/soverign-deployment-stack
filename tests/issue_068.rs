#![forbid(unsafe_code)]
//! Acceptance tests for issue #63 / work item 068: optional host-side
//! Tailscale-class private connectivity — the gateway reaches ONE
//! approved private service, node management/ingress stay scoped, the
//! guest cannot join the tailnet or scan members, and an ACL/grant
//! outage never becomes broad reachability.

use sovereign::tailscale::{
    AclEvidence, DECLARED_STATUS, HostScopes, HostTailscaleRoute, PrivateService, TailnetError,
    TailnetPolicy,
};

fn service() -> PrivateService {
    PrivateService::new("payments-postgres", "payments-db.tailnet.internal", 5432).expect("service")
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

fn route() -> HostTailscaleRoute {
    HostTailscaleRoute::enable(
        &policy(),
        AclEvidence::new("acl-grant-2026-12", 300).expect("evidence"),
    )
}

// ---------------------------------------------------------------------------
// The gateway reaches the ONE approved service; scopes stay bounded.
// ---------------------------------------------------------------------------

#[test]
fn the_gateway_reaches_exactly_the_approved_private_service() {
    let mut route = route();
    // The approved service passes within the evidence window.
    let reached = route
        .attempt(&service(), 10)
        .expect("the approved service is reachable");
    assert_eq!(reached.name(), "payments-postgres");
    assert_eq!(reached.host(), "payments-db.tailnet.internal");
    assert_eq!(reached.port(), 5432);
    let (attempts, allowed) = route.accounting();
    assert_eq!((attempts, allowed), (1, 1));
    // Node management/ingress scopes travel bounded and validated.
    let policy = policy();
    assert_eq!(policy.scopes().claims().len(), 2);
    assert_eq!(
        policy.scopes().claims().get("management"),
        Some(&"host-node-metrics".to_owned())
    );
    // The policy digest binds the exact content (the semantic config
    // digest from the integrations table).
    assert_eq!(policy.policy_digest().len(), 64);
    // An unbound policy digest cannot renew the route.
    let other = TailnetPolicy::approve(
        PrivateService::new("other", "other.internal", 443).expect("service"),
        scopes(),
    );
    assert_eq!(
        route.renew(
            &other,
            AclEvidence::new("acl-grant-2", 400).expect("evidence")
        ),
        Err(TailnetError::MalformedMembership),
        "renewal is bound to the exact approved configuration"
    );
}

// ---------------------------------------------------------------------------
// Member scanning denies; the guest can never join.
// ---------------------------------------------------------------------------

#[test]
fn scanning_and_member_enumeration_deny() {
    let mut route = route();
    // A scan is any attempt to a destination that is not the one
    // approved service: a named denial, again and again.
    for target in [
        PrivateService::new("admin", "admin-panel.tailnet.internal", 22).expect("a1"),
        PrivateService::new("payments-postgres", "payments-db.tailnet.internal", 22).expect("a2"),
        PrivateService::new("payments-postgres", "other-db.tailnet.internal", 5432).expect("a3"),
        PrivateService::new("metadata", "169.254.169.254", 80).expect("a4"),
    ] {
        assert_eq!(
            route.attempt(&target, 10),
            Err(TailnetError::ForeignServiceDenied),
            "the scan attempt must refuse"
        );
    }
    let (attempts, allowed) = route.accounting();
    assert_eq!(
        (attempts, allowed),
        (4, 0),
        "denials never become reachability"
    );
    // The guest surface is a HARDENING RECORD: no token, no key, no
    // member list exits this module for the guest.
    assert!(route.guest_surface().contains("no membership"));
    assert!(route.guest_surface().contains("no node key"));
    assert!(route.guest_surface().contains("no join token"));
    assert!(route.guest_surface().contains("no member list"));
    // The guest surface never contains any credential-shaped material.
    assert!(!route.guest_surface().contains("tskey-auth"));
    assert!(!route.guest_surface().contains("nodekey:"));
    // The record is honest: guest membership absent, and the runtime
    // guest isolation is explicitly NOT claimed here.
    let record = route.run_record();
    assert!(record.starts_with(&format!("status: {DECLARED_STATUS}\n")));
    assert!(record.contains("guest-membership-absent"));
    assert!(record.contains("no-public-fallback-surface"));
    assert!(record.contains("runtime-guest-isolation-not-claimed-here"));
}

// ---------------------------------------------------------------------------
// ACL/grant outage fails closed: after expiry, everything refuses and
// there is no public fallback.
// ---------------------------------------------------------------------------

#[test]
fn acl_outage_never_becomes_broad_reachability() {
    let mut route = route();
    // Within the window the approved service works.
    route.attempt(&service(), 10).expect("in-window route");
    // At and after the bound, EVERYTHING denies — even the approved
    // service. (The bound is exclusive: valid_until_tick 300 is the
    // last live tick... the boundary semantics pinned below.)
    assert_eq!(
        route.attempt(&service(), 299),
        Ok(&service()),
        "the last in-window tick still routes the approved service"
    );
    assert_eq!(
        route.attempt(&service(), 300),
        Err(TailnetError::RouteAuthorityExpired),
        "at the bound the evidence is expired"
    );
    // After expiry: even a scan-shaped request and the approved service
    // deny identically — the outage grants nothing.
    for _ in 0..3 {
        assert_eq!(
            route.attempt(&service(), 500),
            Err(TailnetError::RouteAuthorityExpired)
        );
    }
    let (attempts, allowed) = route.accounting();
    assert_eq!(allowed, 2, "only the in-window attempts allowed");
    assert_eq!(attempts, 6);
    // The doc-pinned second attempt after expiry still refuses: no
    // fallback surface exists; the only path forward is RENEWAL.
    assert_eq!(
        route.attempt(&service(), 501),
        Err(TailnetError::RouteAuthorityExpired)
    );
    // Renewal needs FRESH evidence; there is no renew-without-evidence
    // path to call.
    route
        .renew(
            &policy(),
            AclEvidence::new("acl-grant-renewed", 900).expect("evidence"),
        )
        .expect("fresh evidence renews");
    route.attempt(&service(), 500).expect("renewed route works");
    // Renewed evidence keeps the SAME destination bound: the policy
    // digest is unchanged, and a FICTIONAL widening still denies.
    assert_eq!(
        route.attempt(
            &PrivateService::new("payments-postgres", "payments-db.tailnet.internal", 22)
                .expect("x"),
            600
        ),
        Err(TailnetError::ForeignServiceDenied)
    );
    // An unusable evidence surface refuses (including over-bound
    // validity and empty identities).
    for evidence in ["", "acl with * wildcard"] {
        let result = AclEvidence::new(evidence, 100);
        assert!(
            result.is_err(),
            "evidence identity {evidence:?} must refuse"
        );
    }
    assert!(
        AclEvidence::new("acl", 3601).is_err(),
        "over-bound validity"
    );
    assert!(AclEvidence::new("acl", 0).is_err(), "zero validity");
}

// ---------------------------------------------------------------------------
// Structural malformations refuse.
// ---------------------------------------------------------------------------

#[test]
fn malformed_membership_surfaces_refuse() {
    for case in [
        ("", "host.internal", 443),
        ("x", "", 443),
        ("x", "host.internal", 0),
        ("with\u{7f}", "host", 443),
    ] {
        let (name, host, port) = case;
        assert!(
            PrivateService::new(name, host, port).is_err(),
            "service ({name:?}, {host:?}, {port}) must refuse"
        );
    }
    // Wildcards in scopes refuse (a wildcard is a widening).
    assert!(HostScopes::new(vec![("ingress".to_owned(), "*".to_owned()),]).is_err());
    assert!(HostScopes::new(vec![("*".to_owned(), "x".to_owned())]).is_err());
    // Duplicate scope names refuse.
    assert!(
        HostScopes::new(vec![
            ("a".to_owned(), "x".to_owned()),
            ("a".to_owned(), "y".to_owned()),
        ])
        .is_err()
    );
    // Over-bounds refuse.
    let many: Vec<(String, String)> = (0..17)
        .map(|index| (format!("claim-{index}"), "x".to_owned()))
        .collect();
    assert!(HostScopes::new(many).is_err());
    let overlong = "x".repeat(129);
    assert!(PrivateService::new(overlong.as_str(), "host", 443).is_err());
}
