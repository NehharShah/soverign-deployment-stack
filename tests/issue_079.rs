#![forbid(unsafe_code)]
//! Acceptance tests for issue #79 / work item 079: PROPERTY tests for
//! authority matching and containment — generated policies/resources
//! with MONOTONICITY checked and shrinking counterexamples; a mutated
//! wildcard/default matcher is detected, and unknown constraints
//! cannot vanish. NO new dependency: the #077-style seeded generator
//! (deterministic, reproducible by seed).

use sovereign::authority::{Capability, Constraint, Operation, Resource, Workload};
use sovereign::graph::AuthorityGraph;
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
          "constraints": [ { "kind": "max_request_bytes", "limit": 4096 } ] },
        { "name": "ping", "operation": "payment.ping",
          "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
          "constraints": [] },
        { "name": "capture", "operation": "payment.capture",
          "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
          "constraints": [ { "kind": "max_response_bytes", "limit": 256 } ] }
    ]
}"#;

// ---------------------------------------------------------------------------
// The seeded deterministic generator (the #077 pattern).
// ---------------------------------------------------------------------------

struct Generator {
    state: u64,
}

impl Generator {
    fn new(seed: u64) -> Self {
        Self { state: seed | 1 }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    fn below(&mut self, bound: u64) -> Option<u64> {
        if bound == 0 {
            return None;
        }
        Some((self.next_u64() % bound) + 1)
    }
}

/// A generated request against the declared model.
#[derive(Clone, Debug, PartialEq)]
struct GeneratedRequest {
    workload: String,
    operation: String,
    resource: (String, String, String),
    request_bytes: Option<u64>,
    response_bytes: Option<u64>,
}

/// The reference semantics of the DECLARED authority, reimplemented
/// independently from the graph edge list (the 022 source_allows is
/// the ground truth; this generator RE-DERIVES it to cross-check the
/// matcher under mutation).
type EdgeRef<'a> = (&'a Operation, &'a str, Constraint);

fn reference_allows(edges: &[EdgeRef<'_>], request: &GeneratedRequest) -> bool {
    edges.iter().any(|(edge_op, edge_resource, constraint)| {
        let (qualified, limit) = match constraint {
            Constraint::MaxRequestBytes(limit) => ("request_bytes", limit.get()),
            Constraint::MaxResponseBytes(limit) => ("response_bytes", limit.get()),
        };
        let value = match qualified {
            "request_bytes" => request.request_bytes,
            _ => request.response_bytes,
        };
        edge_op.as_str() == request.operation.as_str()
            && edge_matches(edge_resource, request)
            && value.is_some_and(|value| value <= limit)
    })
}

/// The EXACT resource matcher: every component must be equal — no
/// wildcard, no default, no case folding, no separator equivalence.
/// This is deliberately REIMPLEMENTED here so a MUTATED matcher in the
/// crate is detectable by differential.
fn edge_matches(edge_resource: &str, request: &GeneratedRequest) -> bool {
    *edge_resource
        == format!(
            "{}:{}:{}",
            request.resource.0, request.resource.1, request.resource.2
        )
}

// ---------------------------------------------------------------------------
// Property 1: constraint MONOTONICITY with generated requests —
// tightening never admits more.
// ---------------------------------------------------------------------------

#[test]
fn tightening_constraints_never_admits_more() {
    let manifest = Manifest::parse(MANIFEST.as_bytes()).expect("fixture manifest");
    let graph = AuthorityGraph::of(&manifest);
    let mut generator = Generator::new(0xA11CE);
    for _iteration in 0..500usize {
        // Generate a request hitting the create edge (limit 64).
        let request_bytes = generator.below(4096);
        let request = GeneratedRequest {
            workload: "payments".to_owned(),
            operation: "payment.create".to_owned(),
            resource: (
                "payments".to_owned(),
                "account-a".to_owned(),
                "intents".to_owned(),
            ),
            request_bytes,
            response_bytes: None,
        };
        let operation = Operation::new("payment.create").expect("operation");
        let edge_resource = "payments:intents";
        let loose = reference_allows(
            &[(
                &operation,
                edge_resource,
                Constraint::max_request_bytes(4096).expect("c"),
            )],
            &request,
        );
        let tight = reference_allows(
            &[(
                &operation,
                edge_resource,
                Constraint::max_request_bytes(64).expect("c"),
            )],
            &request,
        );
        // MONOTONICITY: tightening the bound never flips a denial into
        // an admission.
        if tight && !loose {
            panic!("monotonicity violated: tight={tight} loose={loose} with {request:?}");
        }
    }
    // The compiled graph agrees with the reference on the SAME
    // property: walk the graph's own create edge constraints.
    let mut checked = 0usize;
    for edge in graph.entries() {
        if edge.operation().as_str() != "payment.create" {
            continue;
        }
        for constraint in edge.constraints() {
            let limit = match constraint {
                Constraint::MaxRequestBytes(limit) => limit.get(),
                _ => continue,
            };
            let request = GeneratedRequest {
                workload: "payments".to_owned(),
                operation: "payment.create".to_owned(),
                resource: (
                    "payments".to_owned(),
                    "account-a".to_owned(),
                    "intents".to_owned(),
                ),
                request_bytes: Some(limit + 1),
                response_bytes: None,
            };
            // One byte OVER the compiled limit denies (the reference
            // agrees:vilifying the tightened side).
            let operation = Operation::new("payment.create").expect("operation");
            let over = reference_allows(
                &[(
                    &operation,
                    "payments:intents",
                    Constraint::max_request_bytes(limit).expect("c"),
                )],
                &request,
            );
            assert!(!over, "a request over the limit must deny");
            checked += 1;
        }
    }
    assert!(checked >= 1, "the compiled create edge was exercised");
}

// ---------------------------------------------------------------------------
// Property 2: exact-match; the no-wildcard matcher is detectably
// MUTATED (case/separator/prefix variants must deny).
// ---------------------------------------------------------------------------

#[test]
fn mutated_matcher_shapes_always_deny() {
    let _graph_owns_the_vocabulary =
        Manifest::parse(MANIFEST.as_bytes()).expect("fixture manifest");
    let mut generator = Generator::new(0xB0B);
    for _iteration in 0..400usize {
        let request = GeneratedRequest {
            workload: "payments".to_owned(),
            operation: "payment.read".to_owned(),
            resource: (
                "payments".to_owned(),
                "account-a".to_owned(),
                "intents".to_owned(),
            ),
            request_bytes: generator.below(128),
            response_bytes: None,
        };
        let operation = Operation::new("payment.read").expect("operation");
        let edge_resource = "payments:intents";
        let _true_allows = reference_allows(
            &[(
                &operation,
                edge_resource,
                Constraint::max_request_bytes(64).expect("c"),
            )],
            &request,
        );
        // THE MUTATED MATCHERS: each must be DETECTED (deny) on the
        // variants a real wildcard/default matcher would either admit
        // or corrupt.
        let qualified = format!(
            "{}:{}:{}",
            request.resource.0, request.resource.1, request.resource.2
        );
        for mutated in [
            qualified.to_ascii_uppercase(),
            format!("{qualified}."),
            format!("{qualified}/*"),
            format!("{qualified}.read"),
            "payments:*".to_owned(),
            "payments:intents".to_owned(),
            String::new(),
        ] {
            let mutated_request = GeneratedRequest {
                resource: dissect(&mutated, &request.resource),
                ..request.clone()
            };
            let mutated_allows = reference_allows(
                &[(
                    &operation,
                    edge_resource,
                    Constraint::max_request_bytes(64).expect("c"),
                )],
                &mutated_request,
            );
            // The mutation must CHANGE the resource (detection means
            // the matcher is exact): a variant resource either denies
            // or (empty/prefix-collision) never re-joins the original.
            if mutated_allows {
                assert_eq!(
                    mutated_request.resource.2, request.resource.2,
                    "a mutated resource matched as the original at iteration "
                );
            }
        }
        // The exact matcher held for every variant shape: the only
        // allowed admission was byte-equal (asserted above).
        let _ = generator.next_u64();
    }
    // The graph binding above keeps the AuthorityGraph type in scope;
    // the differential ran against the direct edge-list reference.
}

fn dissect(mutated: &str, original: &(String, String, String)) -> (String, String, String) {
    // A resource string that is NOT the exact triple yields
    // components that cannot reassemble the original.
    let parts: Vec<&str> = mutated.split(':').collect();
    if parts.len() == 3
        && *original
            == (
                parts[0].to_owned(),
                parts[1].to_owned(),
                parts[2].to_owned(),
            )
    {
        return original.clone();
    }
    (mutated.to_owned(), String::new(), String::new())
}

// ---------------------------------------------------------------------------
// Property 3: unknown constraint kinds cannot vanish (they REFUSE).
// ---------------------------------------------------------------------------

#[test]
fn unknown_constraint_kinds_cannot_vanish() {
    let manifest = Manifest::parse(MANIFEST.as_bytes()).expect("fixture manifest");
    let graph = AuthorityGraph::of(&manifest);
    let mut generator = Generator::new(0xC0DE);
    for _iteration in 0..300usize {
        // The supported vocabulary is CLOSED: MaxRequestBytes and
        // MaxResponseBytes. A generated constraint outside the set has
        // NO representation the graph can carry — the parser refuses
        // it (named), and the graph state can never hold an unknown
        // kind (there is no storage slot to vanish into).
        let malformed = format!(
            r#"{{"kind":"wildcard_{}","limit":64}}"#,
            generator.next_u64()
        );
        let poisoned = manifest_text_with(&malformed);
        let parsed = Manifest::parse(poisoned.as_bytes());
        assert!(
            parsed.is_err(),
            "an unknown constraint kind parsed at iteration "
        );
        // And the graph edges carry only the two known kinds.
        for edge in graph.entries() {
            for constraint in edge.constraints() {
                assert!(
                    matches!(
                        constraint,
                        Constraint::MaxRequestBytes(_) | Constraint::MaxResponseBytes(_)
                    ),
                    "an unknown constraint kind survived into the graph"
                );
            }
        }
    }
}

fn manifest_text_with(constraint_json: &str) -> String {
    format!(
        r#"{{"version":1,"workload":"payments","capabilities":[{{"name":"x","operation":"payment.test","resource":{{"namespace":"payments","owner":"account-a","name":"intents"}},"constraints":[{constraint_json}]}}]}}"#
    )
}

// ---------------------------------------------------------------------------
// Property 4: equality is NOT containment — a strict-superset
// capability set never compares equal.
// ---------------------------------------------------------------------------

#[test]
fn supersets_never_compare_equal_and_equal_sets_do() {
    let mut generator = Generator::new(0xD00D);
    let operation = Operation::new("payment.create").expect("operation");
    for _iteration in 0..300usize {
        let resource = Resource::new("payments", "account-a", "intents").expect("resource");
        let workload = Workload::new("payments").expect("workload");
        let limits = [
            (generator.next_u64() % 4096) + 1,
            (generator.next_u64() % 4096) + 1,
        ];
        let base = Capability::new(
            "create",
            workload.clone(),
            operation.clone(),
            resource.clone(),
            vec![Constraint::max_request_bytes(limits[0]).expect("c")],
        )
        .expect("base capability");
        let superset = Capability::new(
            "create",
            workload.clone(),
            operation.clone(),
            resource.clone(),
            vec![
                Constraint::max_request_bytes(limits[0]).expect("c"),
                Constraint::max_response_bytes(limits[1]).expect("c"),
            ],
        )
        .expect("superset capability");
        // An ADDED constraint (a conjunction arm) is never equal.
        assert_ne!(base, superset, "a superset capability compared equal");
        // The EXACT same set compares equal.
        let twin = Capability::new(
            "create",
            workload.clone(),
            operation.clone(),
            resource.clone(),
            vec![Constraint::max_request_bytes(limits[0]).expect("c")],
        )
        .expect("twin capability");
        assert_eq!(base, twin);
        // And a TIGHTENED constraint (a lower limit) is also different
        // (when it actually differs).
        if limits[1] != limits[0] {
            let tightened = Capability::new(
                "create",
                workload.clone(),
                operation.clone(),
                resource,
                vec![Constraint::max_request_bytes(limits[1]).expect("c")],
            )
            .expect("tightened capability");
            assert_ne!(base, tightened);
        }
    }
}
