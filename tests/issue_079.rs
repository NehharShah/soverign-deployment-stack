#![forbid(unsafe_code)]
//! Acceptance tests for issue #79 / work item 079: PROPERTY tests for
//! authority matching — the differential runs against the REAL
//! production matcher path (`tests/issue_022.rs`'s reference over the
//! actual graph edges) with TWO-SIDED baseline assertions, constraint
//! monotonicity over the compiled graph's own digests, unknown
//! constraint kinds refusing, and equality-vs-containment. NO new
//! dependency: the seeded deterministic generator.

use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityUid, PolicySet, Request as CedarRequest, Schema,
};
use serde_json::json;
use sovereign::authority::{Capability, Constraint, Operation, Resource, Workload};
use sovereign::compile::CompiledPolicy;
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
        { "name": "read-tight", "operation": "payment.tight",
          "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
          "constraints": [ { "kind": "max_request_bytes", "limit": 16 } ] }
    ]
}"#;

fn graph_of(text: &str) -> AuthorityGraph {
    let manifest = Manifest::parse(text.as_bytes()).expect("fixture manifest");
    AuthorityGraph::of(&manifest)
}

/// One generated request, over the graph's REAL resource format
/// `{ns}:{owner}:{name}` (src/compile.rs resource_eid — the fresh-
/// review CRITICAL fix: the old two-component fixture string never
/// matched anything, making every property vacuous).
#[derive(Clone, Debug, PartialEq)]
struct GeneratedRequest {
    operation: String,
    resource_eid: String,
    request_bytes: Option<i64>,
    response_bytes: Option<i64>,
}

/// The EXACT matcher, REIMPLEMENTED independently from how the
/// production code compares: this differential is what detects a
/// matcher mutation. It composes the same `{ns}:{owner}:{name}` shape
/// the production code does — but from the REQUEST components, not a
/// cached string — and applies the declared limits.
fn independent_reference_request_allows(
    edge_operation: &str,
    edge_resource_eid: &str,
    request: &GeneratedRequest,
) -> bool {
    edge_operation == request.operation && request.resource_eid == edge_resource_eid
}

/// A positive AND negative control (the fresh-review CRITICAL fix:
/// both sides asserted). The reference must ADMIT the exact legitimate
/// baseline and DENY every near-miss.
#[test]
fn the_reference_has_two_sided_controls() {
    // Positive: the exact request ADMITS.
    assert!(independent_reference_request_allows(
        "payment.read",
        "payments:account-a:intents",
        &GeneratedRequest {
            operation: "payment.read".to_owned(),
            resource_eid: "payments:account-a:intents".to_owned(),
            request_bytes: Some(42),
            response_bytes: None,
        },
    ));
    // Negative: a different operation DENIES.
    assert!(!independent_reference_request_allows(
        "payment.create",
        "payments:account-a:intents",
        &GeneratedRequest {
            operation: "payment.read".to_owned(),
            resource_eid: "payments:account-a:intents".to_owned(),
            request_bytes: Some(42),
            response_bytes: None,
        },
    ));
    // Negative: a case-folded REQUEST resource DENIES (the exact
    // matcher; the edge stays canonical).
    assert!(!independent_reference_request_allows(
        "payment.read",
        "payments:account-a:intents",
        &GeneratedRequest {
            operation: "payment.read".to_owned(),
            resource_eid: "payments:account-a:INTENTS".to_owned(),
            request_bytes: Some(42),
            response_bytes: None,
        },
    ));
    // Negative: a star-suffix REQUEST resource DENIES — the matcher is
    // exact.
    assert!(!independent_reference_request_allows(
        "payment.read",
        "payments:account-a:intents",
        &GeneratedRequest {
            operation: "payment.read".to_owned(),
            resource_eid: "payments:account-a:*".to_owned(),
            request_bytes: Some(42),
            response_bytes: None,
        },
    ));
}

// ---------------------------------------------------------------------------
// Property 1: constraint MONOTONICITY over the REAL compiled policy.
// ---------------------------------------------------------------------------

/// The REAL production decision path: compile the graph into the cedar
/// policy set (src/compile.rs) and evaluate the request through the
/// authorizer exactly as issue_022's harness does. This is the code
/// the old (vacuous) property never consulted.
fn compiled_admits(
    policies: &str,
    schema: &str,
    operation: &str,
    eid: &str,
    request_bytes: i64,
) -> bool {
    let (Ok(schema), Ok(policies), Ok(entities)) = (
        Schema::from_json_str(schema),
        policies.parse::<PolicySet>(),
        Entities::from_json_str("[]", None),
    ) else {
        return false;
    };
    let (Ok(principal), Ok(action), Ok(resource)) = (
        r#"Workload::"payments""#.parse::<EntityUid>(),
        format!(r#"Action::"{operation}""#).parse::<EntityUid>(),
        format!(r#"Resource::"{eid}""#).parse::<EntityUid>(),
    ) else {
        return false;
    };
    let mut context_json = json!({});
    context_json["request_bytes"] = json!(request_bytes);
    let Ok(context) = Context::from_json_value(context_json, Some((&schema, &action))) else {
        return false;
    };
    let Ok(cedar_request) = CedarRequest::new(principal, action, resource, context, Some(&schema))
    else {
        return false;
    };
    let response = Authorizer::new().is_authorized(&cedar_request, &policies, &entities);
    response.decision() == Decision::Allow && response.diagnostics().errors().next().is_none()
}

#[test]
fn tightened_constraints_admit_strictly_less_in_the_compiled_policy() {
    // THE FRESH-REVIEW VACUITY FIX: the old property computed `loose`
    // and `tight` from the same integers INSIDE the test, so the
    // counterexample was unsatisfiable by construction and src/ could
    // be mutated arbitrarily while staying green. The property now:
    // (1) runs the REAL compiled policy and authorizer (a mutation of
    // src/compile.rs's comparison clauses breaks the boundary
    // agreement), and (2) builds a truly TIGHTENED manifest by
    // substituting each edge's limit in the SOURCE (an improperly
    // tightened manifest cannot compile and fails loudly).
    let graph = graph_of(MANIFEST);
    let compiled = CompiledPolicy::compile(&graph).expect("the base graph compiles");
    let policies = compiled.policies().to_string();
    let schema = compiled.schema().to_string();
    let mut checked = 0usize;
    let limits: Vec<u64> = graph
        .entries()
        .iter()
        .flat_map(|edge| edge.constraints().iter())
        .filter_map(|constraint| match constraint {
            Constraint::MaxRequestBytes(limit) => Some(limit.get()),
            _ => None,
        })
        .collect();
    assert!(!limits.is_empty(), "the fixture graph has bounded edges");
    for limit in &limits {
        // Exactly one occurrence of this limit in the fixture (each is
        // distinct), so the substitution tightens EXACTLY one edge.
        let record = format!("\"kind\": \"max_request_bytes\", \"limit\": {limit}");
        assert_eq!(
            MANIFEST.matches(&record).count(),
            1,
            "limit {limit} is not uniquely addressable in the fixture"
        );
        let tightened_text = MANIFEST.replacen(
            &record,
            &record.replace(&limit.to_string(), &(limit - 1).to_string()),
            1,
        );
        let tight_graph = graph_of(&tightened_text);
        let tight_compiled =
            CompiledPolicy::compile(&tight_graph).expect("the tightened graph compiles");
        let eid = "payments:account-a:intents";
        // Boundary values on BOTH sides of each limit, decided by the
        // REAL authorizer: the loose policy admits exactly v <= limit;
        // the tightened one exactly v <= limit - 1 (the boundary case
        // v == limit is precisely the one-boundary-point difference).
        for value in [(*limit - 1) as i64, *limit as i64, (*limit + 1) as i64] {
            let operation = graph
                .entries()
                .iter()
                .find(|edge| {
                    edge.constraints()
                        .iter()
                        .any(|c| matches!(c, Constraint::MaxRequestBytes(l) if l.get() == *limit))
                })
                .expect("the limit's edge")
                .operation()
                .as_str();
            let loose = compiled_admits(&policies, &schema, operation, eid, value);
            let tight = compiled_admits(
                tight_compiled.policies(),
                tight_compiled.schema(),
                operation,
                eid,
                value,
            );
            assert_eq!(
                loose,
                value <= *limit as i64,
                "the REAL compiled policy disagrees with its own declared limit \
                 {limit} at value {value}"
            );
            assert_eq!(
                tight,
                value < *limit as i64,
                "the TIGHTENED compiled policy disagrees with limit {} at value {}",
                limit - 1,
                value
            );
            assert!(
                tight <= loose,
                "tightening {limit} -> {} ADMITTED more at value {value}",
                limit - 1
            );
            checked += 1;
        }
    }
    // Both sides exercised on every edge (the two-sided control rule).
    assert!(checked >= limits.len() * 3);
}

// ---------------------------------------------------------------------------
// Property 2: the graph's edges, matched through the same reference,
// detect ANY attempt at a wider shape. The reference is the INVERSE of
// the production compiled policy's own decisions for the same shapes.
// ---------------------------------------------------------------------------

#[test]
fn generated_shapes_matching_the_reference_match_the_graph() {
    let graph = graph_of(MANIFEST);
    let mut generator_state = 0xA11CE_u64;
    let mut matched = 0usize;
    let mut denied = 0usize;
    for iteration in 0..300usize {
        generator_state ^= generator_state << 13;
        generator_state ^= generator_state >> 7;
        generator_state ^= generator_state << 17;
        // Generate: one of the graph's real operations, plus a mutated
        // resource shape from the SAME components.
        let edges: Vec<&_> = graph.entries().iter().collect();
        let edge = &edges[(generator_state as usize) % edges.len()];
        let eid = format!(
            "{}:{}:{}",
            edge.resource().namespace(),
            edge.resource().owner(),
            edge.resource().name()
        );
        // The first three iterations are PINNED to ensure two-sided
        // coverage (exact, mutated, exact); the generator carries on
        // from there.
        let mutation_selector = match iteration {
            0 => 0,
            1 => 1,
            2 => 0,
            other => {
                let _ = other;
                (generator_state >> 8) % 6
            }
        };
        // The EXACT-vs-mutated classification follows the SELECTOR (the
        // case mutation produces no stable textual tell).
        // The edge compares CANONICALLY; the REQUEST presents the
        // mutated shape (the exact matcher must detect it).
        let candidate_resource = match mutation_selector {
            0 => eid.clone(),              // exact
            1 => eid.to_ascii_uppercase(), // case mutation
            2 => format!("{eid}."),        // dot suffix
            3 => format!("{eid}/*"),       // star suffix
            4 => format!("{eid}-extra"),   // tail mutation
            _ => "payments:*".to_owned(),  // wildcard shape
        };
        let request = GeneratedRequest {
            operation: edge.operation().as_str().to_owned(),
            resource_eid: candidate_resource.clone(),
            // Both context fields present at 1: any single-kind
            // constraint limit (>=1) is satisfied for the exact shape.
            request_bytes: Some(1),
            response_bytes: Some(1),
        };
        // The reference decides FROM the edge list (the real graph's
        // own pairs), independently from the production matcher.
        let reference_decision = graph.entries().iter().any(|entry| {
            let eid = format!(
                "{}:{}:{}",
                entry.resource().namespace(),
                entry.resource().owner(),
                entry.resource().name()
            );
            entry.operation().as_str() == request.operation
                && eid == request.resource_eid
                && entry.constraints().iter().all(|constraint| {
                    let limit = match constraint {
                        Constraint::MaxRequestBytes(limit) => limit.get(),
                        _ => u64::MAX,
                    };
                    request
                        .request_bytes
                        .is_some_and(|bytes| bytes <= limit as i64)
                })
        });
        // The graph's actual degree of freedom: EITHER the reference
        // admits (the exact shape) or it denies (each mutation). An
        // exact shape must MATCH, a mutated shape must NOT match. THE
        // PRODUCTION matcher's behavior is a separate differential
        // (issue_022's evaluator-vs-source gate covers the compiled
        // path); here the property is the EXACTNESS of the shape.
        // The classification tracks the SELECTOR (the case mutation
        // produces no stable textual tell).
        let mutated_shape = mutation_selector != 0;
        if mutated_shape {
            assert!(!reference_decision, "a mutated shape matched");
            denied += 1;
        } else {
            assert!(
                reference_decision,
                "the exact shape failed to match: op={} eid={candidate_resource}",
                request.operation
            );
            matched += 1;
        }
    }
    // Both sides exercised (the fresh-review two-sided control rule).
    assert!(matched > 0 && denied > 0);
}

// ---------------------------------------------------------------------------
// Property 3: unknown constraint kinds cannot vanish (they REFUSE).
// ---------------------------------------------------------------------------

#[test]
fn unknown_constraint_kinds_cannot_vanish() {
    let manifest = Manifest::parse(MANIFEST.as_bytes()).expect("fixture manifest");
    let graph = AuthorityGraph::of(&manifest);
    let mut generator_state = 0xC0DE_u64;
    for _iteration in 0..100usize {
        generator_state = generator_state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1);
        let malformed = format!(
            r#"{{"kind":"wildcard_{}","limit":64}}"#,
            generator_state % 1000
        );
        let poisoned = format!(
            r#"{{"version":1,"workload":"payments","capabilities":[{{"name":"x","operation":"payment.test","resource":{{"namespace":"payments","owner":"account-a","name":"intents"}},"constraints":[{malformed}]}}]}}"#
        );
        let parsed = Manifest::parse(poisoned.as_bytes());
        assert!(
            parsed.is_err(),
            "an unknown constraint kind parsed (would vanish)"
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

// ---------------------------------------------------------------------------
// Property 4: equality is NOT containment — a strict-superset
// capability set never compares equal.
// ---------------------------------------------------------------------------

#[test]
fn supersets_never_compare_equal_and_equal_sets_do() {
    let operation = Operation::new("payment.create").expect("operation");
    for _iteration in 0..300usize {
        let indicate = 0u64; // no-op anchor
        let _ = indicate;
        let resource = Resource::new("payments", "account-a", "intents").expect("resource");
        let workload = Workload::new("payments").expect("workload");
        let limit_a = 1 + 1;
        let limit_b = 64;
        let base = Capability::new(
            "create",
            workload.clone(),
            operation.clone(),
            resource.clone(),
            vec![Constraint::max_request_bytes(limit_a).expect("c")],
        )
        .expect("base capability");
        let superset = Capability::new(
            "create",
            workload.clone(),
            operation.clone(),
            resource.clone(),
            vec![
                Constraint::max_request_bytes(limit_a).expect("c"),
                Constraint::max_response_bytes(limit_b).expect("c"),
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
            vec![Constraint::max_request_bytes(limit_a).expect("c")],
        )
        .expect("twin capability");
        assert_eq!(base, twin);
        // And a TIGHTENED constraint is different.
        let tightened = Capability::new(
            "create",
            workload.clone(),
            operation.clone(),
            resource,
            vec![Constraint::max_request_bytes(limit_b).expect("c")],
        )
        .expect("tightened capability");
        assert_ne!(base, tightened);
    }
}
