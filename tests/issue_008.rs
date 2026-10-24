#![forbid(unsafe_code)]

use std::collections::HashSet;

use sovereign::authority::{
    Capability, Constraint, Decision, EnforcementStrength, Operation, Resource, ValidationError,
    Workload,
};

fn workload() -> Workload {
    Workload::new("payments").unwrap()
}

fn operation() -> Operation {
    Operation::new("payment.create").unwrap()
}

fn resource() -> Resource {
    Resource::new("payments", "account-a", "intents").unwrap()
}

fn capability(constraints: impl IntoIterator<Item = Constraint>) -> Capability {
    Capability::new(
        "create-payment",
        workload(),
        operation(),
        resource(),
        constraints,
    )
    .unwrap()
}

#[test]
fn valid_symbols_remain_exact_and_case_sensitive() {
    for name in [
        "a",
        "0",
        "payments-prod",
        "payment.create",
        "tenant_1",
        "AccountA",
    ] {
        assert_eq!(Workload::new(name).unwrap().as_str(), name);
        assert_eq!(Operation::new(name).unwrap().as_str(), name);
    }
    assert_ne!(
        Workload::new("AccountA").unwrap(),
        Workload::new("accounta").unwrap()
    );
    assert!(Workload::new("a".repeat(128)).is_ok());
}

#[test]
fn every_identifier_entry_point_rejects_ambiguous_input() {
    let invalid = [
        "",
        " ",
        " payments",
        "payments ",
        "pay\nments",
        "pay\0ments",
        "pay\tments",
        "*",
        "pay*",
        "pay?",
        ".",
        "..",
        "a..b",
        "a/../b",
        "a/b",
        "a\\b",
        "a%2fb",
        "https://service",
        "a:b",
        "a@b",
        ".a",
        "a.",
        "-a",
        "a_",
        "caf\u{00e9}",
        "p\u{0430}yments",
        "a\u{200b}b",
    ];
    for name in invalid
        .iter()
        .map(|s| (*s).to_owned())
        .chain(std::iter::once("a".repeat(129)))
    {
        assert!(Workload::new(&name).is_err(), "accepted workload {name:?}");
        assert!(
            Operation::new(&name).is_err(),
            "accepted operation {name:?}"
        );
        assert!(Resource::new(&name, "owner", "name").is_err());
        assert!(Resource::new("namespace", &name, "name").is_err());
        assert!(Resource::new("namespace", "owner", &name).is_err());
        assert!(Capability::new(&name, workload(), operation(), resource(), []).is_err());
    }
}

#[test]
fn resources_keep_namespace_owner_and_name_separate() {
    let reference = resource();
    assert_eq!(reference.namespace(), "payments");
    assert_eq!(reference.owner(), "account-a");
    assert_eq!(reference.name(), "intents");
    assert_ne!(
        reference,
        Resource::new("storage", "account-a", "intents").unwrap()
    );
    assert_ne!(
        reference,
        Resource::new("payments", "account-b", "intents").unwrap()
    );
    assert_ne!(
        reference,
        Resource::new("payments", "account-a", "customers").unwrap()
    );
    assert_ne!(
        Resource::new("ab", "c", "d").unwrap(),
        Resource::new("a", "bc", "d").unwrap()
    );
}

#[test]
fn capability_retains_the_complete_declaration() {
    let request = Constraint::max_request_bytes(128).unwrap();
    let response = Constraint::max_response_bytes(256).unwrap();
    let grant = capability([request, response]);
    assert_eq!(grant.name(), "create-payment");
    assert_eq!(grant.workload(), &workload());
    assert_eq!(grant.operation(), &operation());
    assert_eq!(grant.resource(), &resource());
    assert_eq!(grant.constraints(), &[request, response]);
    assert_eq!(grant.clone(), grant);
}

#[test]
fn conjunction_order_does_not_change_equality_or_hashing() {
    let request = Constraint::max_request_bytes(128).unwrap();
    let response = Constraint::max_response_bytes(256).unwrap();
    let first = capability([request, response]);
    let reordered = capability([response, request]);
    assert_eq!(first, reordered);
    assert_eq!(HashSet::from([first, reordered]).len(), 1);
}

#[test]
fn repeated_constraint_kinds_are_errors_not_deduplication_or_last_write_wins() {
    for limits in [[128, 128], [128, 256], [256, 128]] {
        for constraints in [
            limits.map(|n| Constraint::max_request_bytes(n).unwrap()),
            limits.map(|n| Constraint::max_response_bytes(n).unwrap()),
        ] {
            assert!(matches!(
                Capability::new("create", workload(), operation(), resource(), constraints),
                Err(ValidationError::DuplicateConstraint { .. })
            ));
        }
    }
}

#[test]
fn constraints_never_disappear_or_compare_equal_after_changes() {
    let constrained = capability([Constraint::max_request_bytes(128).unwrap()]);
    assert_ne!(constrained, capability([]));
    assert_ne!(
        constrained,
        capability([Constraint::max_request_bytes(129).unwrap()])
    );
    assert_ne!(
        constrained,
        capability([Constraint::max_response_bytes(128).unwrap()])
    );
    assert_eq!(constrained.constraints().len(), 1);
}

#[test]
fn capability_equality_includes_every_authority_field() {
    let original = capability([]);
    for other in [
        Capability::new("another-name", workload(), operation(), resource(), []).unwrap(),
        Capability::new(
            "create-payment",
            Workload::new("another-workload").unwrap(),
            operation(),
            resource(),
            [],
        )
        .unwrap(),
        Capability::new(
            "create-payment",
            workload(),
            Operation::new("payment.delete").unwrap(),
            resource(),
            [],
        )
        .unwrap(),
        Capability::new(
            "create-payment",
            workload(),
            operation(),
            Resource::new("payments", "account-b", "intents").unwrap(),
            [],
        )
        .unwrap(),
    ] {
        assert_ne!(original, other);
    }
}

#[test]
fn limits_reject_zero_and_preserve_large_values() {
    assert!(matches!(
        Constraint::max_request_bytes(0),
        Err(ValidationError::ZeroLimit { .. })
    ));
    assert!(matches!(
        Constraint::max_response_bytes(0),
        Err(ValidationError::ZeroLimit { .. })
    ));
    let limit = Constraint::max_request_bytes(u64::MAX).unwrap();
    assert!(matches!(limit, Constraint::MaxRequestBytes(n) if n.get() == u64::MAX));
    assert_ne!(
        Constraint::max_request_bytes(1).unwrap(),
        Constraint::max_response_bytes(1).unwrap()
    );
}

#[test]
fn absent_decision_defaults_to_deny() {
    assert_eq!(Decision::default(), Decision::Deny);
    assert_ne!(Decision::Deny, Decision::Allow);
}

#[test]
fn enforcement_descriptions_keep_the_boundary_and_scope_explicit() {
    let semantic = EnforcementStrength::OperationAndResource {
        operation: operation(),
        resource: resource(),
    };
    let destination = EnforcementStrength::NetworkDestination {
        destination: resource(),
    };
    let role = EnforcementStrength::UpstreamRole { role: resource() };
    assert_ne!(semantic, destination);
    assert_ne!(destination, role);
    assert_ne!(
        semantic,
        EnforcementStrength::OperationAndResource {
            operation: Operation::new("payment.delete").unwrap(),
            resource: resource(),
        }
    );
    assert_ne!(
        role,
        EnforcementStrength::UpstreamRole {
            role: Resource::new("database", "account-b", "reader").unwrap(),
        }
    );
}
