#![forbid(unsafe_code)]
//! Acceptance tests for issue #20: normalising manifests into the authority
//! graph. Equivalence canonicalises, every semantic difference stays distinct,
//! no declared constraint is dropped, and no normalisation step can widen or
//! narrow the declared authority (INV-005/011/012).

use sovereign::authority::Constraint;
use sovereign::graph::AuthorityGraph;
use sovereign::manifest::Manifest;

fn parse(text: &str) -> Manifest {
    Manifest::parse(text.as_bytes()).expect("fixture failed to parse")
}

fn normalize(text: &str) -> AuthorityGraph {
    AuthorityGraph::of(&parse(text))
}

const TWO_CAPABILITIES: &str = r#"{
    "version": 1,
    "workload": "payments",
    "capabilities": [
        { "name": "zebra", "operation": "payment.capture",
          "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
          "constraints": [ { "kind": "max_response_bytes", "limit": 4096 } ] },
        { "name": "alpha", "operation": "payment.create",
          "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
          "constraints": [
              { "kind": "max_response_bytes", "limit": 4096 },
              { "kind": "max_request_bytes", "limit": 64 }
          ] }
    ]
}"#;

#[test]
fn documented_manifest_normalizes_to_a_canonically_ordered_graph() {
    let graph = normalize(TWO_CAPABILITIES);
    assert_eq!(graph.workload().as_str(), "payments");
    assert_eq!(graph.entries().len(), 2);
    // Canonical order is by operation, not by declaration order or name:
    // "alpha" was declared second, but "payment.capture" sorts before
    // "payment.create" bytewise.
    assert_eq!(graph.entries()[0].operation().as_str(), "payment.capture");
    assert_eq!(graph.entries()[1].operation().as_str(), "payment.create");
    assert_eq!(
        graph.entries()[1].constraints(),
        [
            Constraint::max_request_bytes(64).unwrap(),
            Constraint::max_response_bytes(4096).unwrap(),
        ]
    );
    assert_eq!(
        graph.entries()[0].constraints(),
        [Constraint::max_response_bytes(4096).unwrap()]
    );
    assert_eq!(graph.entries()[1].resource().name(), "intents");
}

#[test]
fn reordering_declarations_and_constraints_yields_the_identical_graph() {
    let reordered = r#"{
        "version": 1,
        "workload": "payments",
        "capabilities": [
            { "name": "alpha", "operation": "payment.create",
              "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
              "constraints": [
                  { "kind": "max_request_bytes", "limit": 64 },
                  { "kind": "max_response_bytes", "limit": 4096 }
              ] },
            { "name": "zebra", "operation": "payment.capture",
              "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
              "constraints": [ { "kind": "max_response_bytes", "limit": 4096 } ] }
        ]
    }"#;
    assert_eq!(normalize(TWO_CAPABILITIES), normalize(reordered));
}

#[test]
fn capability_names_are_syntax_and_do_not_change_the_graph() {
    let renamed = TWO_CAPABILITIES
        .replace("zebra", "renamed-zebra")
        .replace("alpha", "renamed-alpha");
    assert_eq!(normalize(TWO_CAPABILITIES), normalize(&renamed));
}

#[test]
fn every_semantic_difference_produces_a_different_graph() {
    let base = normalize(TWO_CAPABILITIES);
    let changes = [
        (TWO_CAPABILITIES.replace("payment.create", "payment.update"), "operation"),
        (TWO_CAPABILITIES.replace("\"owner\": \"account-a\"", "\"owner\": \"account-b\""), "owner"),
        (TWO_CAPABILITIES.replace("\"namespace\": \"payments\"", "\"namespace\": \"billing\""), "namespace"),
        (TWO_CAPABILITIES.replace("\"name\": \"intents\"", "\"name\": \"captures\""), "resource.name"),
        (TWO_CAPABILITIES.replace("\"limit\": 64", "\"limit\": 128"), "limit"),
        (TWO_CAPABILITIES.replace("\"limit\": 4096 } ] },", "\"limit\": 4096 }, { \"kind\": \"max_request_bytes\", \"limit\": 8 } ] },"),
         "extra constraint"),
        (TWO_CAPABILITIES.replace(
            "\"operation\": \"payment.capture\",\n          \"resource\": { \"namespace\": \"payments\", \"owner\": \"account-a\", \"name\": \"intents\" },\n          \"constraints\": [ { \"kind\": \"max_response_bytes\"",
            "\"operation\": \"payment.capture\",\n          \"resource\": { \"namespace\": \"payments\", \"owner\": \"account-a\", \"name\": \"intents\" },\n          \"constraints\": [ { \"kind\": \"max_request_bytes\"",
        ), "constraint kind"),
        (TWO_CAPABILITIES.replace("\"workload\": \"payments\"", "\"workload\": \"billing\""), "workload"),
    ];
    for (text, label) in changes {
        assert_ne!(
            base,
            normalize(&text),
            "graph conflated a difference in {label}"
        );
    }
}

#[test]
fn case_sensitive_identifiers_stay_distinct_edges() {
    for (label, text) in [
        (
            "operation",
            TWO_CAPABILITIES.replace("payment.create", "Payment.Create"),
        ),
        (
            "resource.name",
            TWO_CAPABILITIES.replace("\"name\": \"intents\"", "\"name\": \"Intents\""),
        ),
        (
            "resource.owner",
            TWO_CAPABILITIES.replace("account-a", "Account-A"),
        ),
    ] {
        assert_ne!(
            normalize(TWO_CAPABILITIES),
            normalize(&text),
            "graph conflated case in {label}"
        );
        assert_eq!(
            normalize(&text).entries().len(),
            2,
            "case difference collapsed edges in {label}"
        );
    }
    assert!(
        normalize(&TWO_CAPABILITIES.replace("payment.create", "Payment.Create"))
            .entries()
            .iter()
            .any(|entry| entry.operation().as_str() == "Payment.Create")
    );
}

#[test]
fn constraint_values_participate_in_canonical_order_regardless_of_declaration() {
    // Same operation and resource, two different constraints, declared in
    // opposite orders across two manifests: the graphs must be identical with
    // a fixed entry order. This is the test that goes red if constraints are
    // dropped from the canonical comparison.
    let first = r#"{
        "version": 1, "workload": "payments",
        "capabilities": [
            { "name": "narrow", "operation": "payment.create",
              "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
              "constraints": [ { "kind": "max_request_bytes", "limit": 64 } ] },
            { "name": "broad", "operation": "payment.create",
              "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
              "constraints": [ { "kind": "max_request_bytes", "limit": 4096 } ] }
        ]
    }"#;
    let second = r#"{
        "version": 1, "workload": "payments",
        "capabilities": [
            { "name": "broad", "operation": "payment.create",
              "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
              "constraints": [ { "kind": "max_request_bytes", "limit": 4096 } ] },
            { "name": "narrow", "operation": "payment.create",
              "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
              "constraints": [ { "kind": "max_request_bytes", "limit": 64 } ] }
        ]
    }"#;
    let (a, b) = (normalize(first), normalize(second));
    assert_eq!(a, b);
    let limits = |graph: &AuthorityGraph| {
        graph
            .entries()
            .iter()
            .map(|entry| match entry.constraints()[0] {
                Constraint::MaxRequestBytes(limit) => limit.get(),
                Constraint::MaxResponseBytes(_) => unreachable!("kind was changed"),
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(limits(&a), [64, 4096], "entries are not in canonical order");
    assert_eq!(
        limits(&b),
        [64, 4096],
        "declaration order leaked into the graph"
    );
}

#[test]
fn shared_operation_and_resource_with_different_constraints_keep_both() {
    let text = r#"{
        "version": 1, "workload": "payments",
        "capabilities": [
            { "name": "narrow", "operation": "payment.create",
              "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
              "constraints": [ { "kind": "max_request_bytes", "limit": 64 } ] },
            { "name": "broad", "operation": "payment.create",
              "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
              "constraints": [ { "kind": "max_request_bytes", "limit": 4096 } ] }
        ]
    }"#;
    let manifest = parse(text);
    let graph = AuthorityGraph::of(&manifest);
    assert_no_widening_or_narrowing(&manifest, &graph);
    assert_eq!(graph.entries().len(), 2, "distinct constraints were merged");
    let limits: Vec<u64> = graph
        .entries()
        .iter()
        .map(|entry| match entry.constraints()[0] {
            Constraint::MaxRequestBytes(limit) => limit.get(),
            Constraint::MaxResponseBytes(_) => unreachable!("kind was changed"),
        })
        .collect();
    assert!(limits.contains(&64) && limits.contains(&4096));
}

#[test]
fn exact_duplicates_collapse_without_widening_or_narrowing() {
    let single = r#"{
        "version": 1, "workload": "payments",
        "capabilities": [
            { "name": "one", "operation": "payment.create",
              "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
              "constraints": [ { "kind": "max_request_bytes", "limit": 64 } ] }
        ]
    }"#;
    let doubled = r#"{
        "version": 1, "workload": "payments",
        "capabilities": [
            { "name": "one", "operation": "payment.create",
              "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
              "constraints": [ { "kind": "max_request_bytes", "limit": 64 } ] },
            { "name": "two", "operation": "payment.create",
              "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
              "constraints": [ { "kind": "max_request_bytes", "limit": 64 } ] }
        ]
    }"#;
    let doubled_manifest = parse(doubled);
    let graph = AuthorityGraph::of(&doubled_manifest);
    assert_no_widening_or_narrowing(&doubled_manifest, &graph);
    assert_eq!(graph.entries().len(), 1, "exact duplicates were kept apart");
    assert_eq!(
        graph,
        normalize(single),
        "deduplication changed declared authority"
    );
}

/// Declaration-level reconstruction invariant: every graph entry equals some
/// declared capability and every declared capability is represented by an
/// equal entry — nothing synthesised, nothing dropped.
fn assert_no_widening_or_narrowing(manifest: &Manifest, graph: &AuthorityGraph) {
    for entry in graph.entries() {
        assert!(
            manifest.capabilities().iter().any(|capability| {
                capability.operation() == entry.operation()
                    && capability.resource() == entry.resource()
                    && capability.constraints() == entry.constraints()
            }),
            "graph contains an entry no capability declared"
        );
    }
    for capability in manifest.capabilities() {
        assert!(
            graph.entries().iter().any(|entry| {
                entry.operation() == capability.operation()
                    && entry.resource() == capability.resource()
                    && entry.constraints() == capability.constraints()
            }),
            "a declared capability is missing from the graph"
        );
    }
}

#[test]
fn normalisation_neither_widens_nor_narrows_the_declaration() {
    let manifest = parse(TWO_CAPABILITIES);
    assert_no_widening_or_narrowing(&manifest, &AuthorityGraph::of(&manifest));
}

#[test]
fn all_declared_constraints_survive_normalisation_exactly() {
    let text = r#"{
        "version": 1, "workload": "payments",
        "capabilities": [
            { "name": "a", "operation": "payment.create",
              "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
              "constraints": [
                  { "kind": "max_request_bytes", "limit": 64 },
                  { "kind": "max_response_bytes", "limit": 4096 }
              ] },
            { "name": "b", "operation": "payment.read",
              "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
              "constraints": [ { "kind": "max_request_bytes", "limit": 128 } ] }
        ]
    }"#;
    let graph = normalize(text);
    let create = graph
        .entries()
        .iter()
        .find(|entry| entry.operation().as_str() == "payment.create")
        .expect("entry dropped");
    assert_eq!(
        create.constraints(),
        [
            Constraint::max_request_bytes(64).unwrap(),
            Constraint::max_response_bytes(4096).unwrap(),
        ],
        "constraints were dropped or reordered non-canonically"
    );
    let read = graph
        .entries()
        .iter()
        .find(|entry| entry.operation().as_str() == "payment.read")
        .expect("entry dropped");
    assert_eq!(
        read.constraints(),
        [Constraint::max_request_bytes(128).unwrap()]
    );
}

#[test]
fn normalisation_is_deterministic() {
    let first = normalize(TWO_CAPABILITIES);
    let second = normalize(TWO_CAPABILITIES);
    assert_eq!(first, second);
    // Canonical order is observable and stable, not just equality.
    assert_eq!(first.entries(), second.entries());
}

#[test]
fn a_manifest_without_capabilities_normalizes_to_an_empty_graph() {
    let graph = normalize(r#"{ "version": 1, "workload": "payments", "capabilities": [] }"#);
    assert!(graph.is_empty());
    assert_eq!(graph.entries(), []);
    assert_eq!(graph.workload().as_str(), "payments");
}
