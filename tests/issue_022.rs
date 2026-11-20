#![forbid(unsafe_code)]
//! Acceptance tests for issue #22: compiling the authority graph must never
//! widen the declared authority. The bounded corpus checks every generated
//! decision against a fail-closed reference of the source semantics; widened
//! counterexamples (a dropped constraint, and an undeclared action with a
//! matching widened schema) prove the subset gate can actually fail.

use cedar_policy::{Authorizer, Context, Decision, Entities, EntityUid, Request, Schema};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sovereign::authority::Constraint;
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
        { "name": "ping", "operation": "payment.ping",
          "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
          "constraints": [] }
    ]
}"#;

fn graph_of(text: &str) -> AuthorityGraph {
    let manifest = Manifest::parse(text.as_bytes()).expect("fixture manifest");
    AuthorityGraph::of(&manifest)
}

/// One corpus request: the exact triple plus a context with the known field
/// (present or absent) and an optional unknown attribute.
#[derive(Clone, Debug)]
struct Requested {
    workload: &'static str,
    operation: &'static str,
    resource: (&'static str, &'static str, &'static str),
    request_bytes: Option<i64>,
    unknown_attribute: bool,
}

impl Requested {
    fn context(&self) -> Value {
        let mut context = json!({});
        if let Some(bytes) = self.request_bytes {
            context["request_bytes"] = json!(bytes);
        }
        if self.unknown_attribute {
            context["backdoor"] = json!("exfiltrate");
        }
        context
    }

    fn resource_eid(&self) -> String {
        format!(
            "{}:{}:{}",
            self.resource.0, self.resource.1, self.resource.2
        )
    }
}

/// The fail-closed reference of the DECLARED authority: an edge allows a
/// request iff workload, operation and resource match exactly and every
/// declared constraint is satisfied by a present attribute. The reference
/// implements the declared arithmetic exactly (an upper limit is an upper
/// limit); unknown context attributes deny the request outright, and an
/// attribute required by an edge's constraints but absent denies that edge —
/// the project's chosen fail-closed semantics (evidence 021).
fn source_allows(graph: &AuthorityGraph, request: &Requested) -> bool {
    if request.unknown_attribute {
        return false;
    }
    graph.entries().iter().any(|edge| {
        edge.operation().as_str() == request.operation
            && edge.resource().namespace() == request.resource.0
            && edge.resource().owner() == request.resource.1
            && edge.resource().name() == request.resource.2
            && edge.constraints().iter().all(|constraint| {
                let (field, limit) = match constraint {
                    Constraint::MaxRequestBytes(limit) => ("request_bytes", limit.get()),
                    Constraint::MaxResponseBytes(limit) => ("response_bytes", limit.get()),
                };
                match field {
                    "request_bytes" => request
                        .request_bytes
                        .is_some_and(|value| value <= limit as i64),
                    _ => false,
                }
            })
            && graph.workload().as_str() == request.workload
    })
}

/// Evaluate a policy set (real or counterexample) for one request, with
/// schema-validated requests exactly as the gateway will make them. Any
/// construction, validation or evaluation error denies (fail closed), so a
/// broken artifact can only ever narrow, never widen — and the narrowing
/// check below reports even that.
fn cedar_decision(policies: &str, schema: &str, request: &Requested) -> bool {
    let schema = match Schema::from_json_str(schema) {
        Ok(schema) => schema,
        Err(_) => return false,
    };
    let policies: cedar_policy::PolicySet = match policies.parse() {
        Ok(policies) => policies,
        Err(_) => return false,
    };
    let entities = match Entities::from_json_str("[]", None) {
        Ok(entities) => entities,
        Err(_) => return false,
    };
    let (principal, action, resource): (EntityUid, EntityUid, EntityUid) = match (
        format!(r#"Workload::"{}""#, request.workload).parse(),
        format!(r#"Action::"{}""#, request.operation).parse(),
        format!(r#"Resource::"{}""#, request.resource_eid()).parse(),
    ) {
        (Ok(principal), Ok(action), Ok(resource)) => (principal, action, resource),
        _ => return false,
    };
    let context = match Context::from_json_value(request.context(), Some((&schema, &action))) {
        Ok(context) => context,
        Err(_) => return false,
    };
    let cedar_request = match Request::new(principal, action, resource, context, Some(&schema)) {
        Ok(request) => request,
        Err(_) => return false,
    };
    let response = Authorizer::new().is_authorized(&cedar_request, &policies, &entities);
    let errored = response
        .diagnostics()
        .errors()
        .map(ToString::to_string)
        .any(|_| true);
    response.decision() == Decision::Allow && !errored
}

/// The bounded corpus: boundary values at and beyond every constraint limit,
/// a negative boundary, absent attributes, unknown attributes and
/// wrong-scope requests.
fn corpus() -> Vec<Requested> {
    let at = ("payments", "account-a", "intents");
    let wrong_resource = ("payments", "account-b", "intents");
    let mut requests = Vec::new();
    for bytes in [-1, 0, 63, 64, 65, 4095, 4096, 4097] {
        for operation in ["payment.create", "payment.read", "payment.ping"] {
            requests.push(Requested {
                workload: "payments",
                operation,
                resource: at,
                request_bytes: Some(bytes),
                unknown_attribute: false,
            });
        }
    }
    for operation in ["payment.create", "payment.read", "payment.ping"] {
        requests.push(Requested {
            workload: "payments",
            operation,
            resource: at,
            request_bytes: None,
            unknown_attribute: false,
        });
        requests.push(Requested {
            workload: "payments",
            operation,
            resource: at,
            request_bytes: Some(1),
            unknown_attribute: true,
        });
        requests.push(Requested {
            workload: "payments",
            operation,
            resource: wrong_resource,
            request_bytes: Some(1),
            unknown_attribute: false,
        });
        requests.push(Requested {
            workload: "billing",
            operation,
            resource: at,
            request_bytes: Some(1),
            unknown_attribute: false,
        });
    }
    requests.push(Requested {
        workload: "payments",
        operation: "payment.delete",
        resource: at,
        request_bytes: Some(1),
        unknown_attribute: false,
    });
    requests
}

/// The subset gate (INV-011): every request the compiled policy allows must be
/// allowed by the declared authority. Returns the widened requests.
fn subset_violations(graph: &AuthorityGraph, policies: &str, schema: &str) -> Vec<Requested> {
    corpus()
        .into_iter()
        .filter(|request| {
            cedar_decision(policies, schema, request) && !source_allows(graph, request)
        })
        .collect()
}

#[test]
fn compiled_decisions_are_a_subset_of_the_declared_authority() {
    let graph = graph_of(MANIFEST);
    let compiled = CompiledPolicy::compile(&graph).expect("compilation failed");
    let violations = subset_violations(&graph, compiled.policies(), compiled.schema());
    assert!(
        violations.is_empty(),
        "compiled policy widened authority: {violations:?}"
    );
    // The exact compiler also agrees everywhere on this corpus: no source
    // allowance is lost. Narrowing is INV-011-safe but is a defect of this
    // compiler and is reported, never silently accepted.
    let narrowed: Vec<String> = corpus()
        .into_iter()
        .filter(|request| {
            !cedar_decision(compiled.policies(), compiled.schema(), request)
                && source_allows(&graph, request)
        })
        .map(|request| {
            format!(
                "{:?}",
                (
                    request.operation,
                    request.request_bytes,
                    request.unknown_attribute
                )
            )
        })
        .collect();
    assert!(
        narrowed.is_empty(),
        "compiled policy narrowed the declaration on: {narrowed:?}"
    );
}

#[test]
fn widened_counterexamples_fail_the_subset_gate() {
    let graph = graph_of(MANIFEST);
    let compiled = CompiledPolicy::compile(&graph).expect("compilation failed");

    // Counterexample 1: a compiler bug that drops a declared constraint.
    // The schema is unchanged; the widened permit alone must be caught.
    let dropped = compiled
        .policies()
        .replace("when { context.request_bytes <= 64 }", "when { true }");
    assert_ne!(
        &dropped,
        compiled.policies(),
        "counterexample injection failed"
    );
    assert!(
        !subset_violations(&graph, &dropped, compiled.schema()).is_empty(),
        "the subset gate failed to catch a dropped constraint"
    );

    // Counterexample 2: a compiler bug that widens the action AND emits a
    // matching widened schema (a consistent-but-wider artifact, the realistic
    // failure mode): an undeclared operation must be caught.
    let widened_schema: String = {
        let mut schema: Value = serde_json::from_str(compiled.schema()).expect("schema json");
        let read = schema[""]["actions"]["payment.read"].clone();
        schema[""]["actions"]["payment.delete"] = read;
        serde_json::to_string_pretty(&schema).expect("schema serialization")
    };
    let widened_policies = compiled.policies().replace(
        r#"action == Action::"payment.read""#,
        r#"action in [Action::"payment.read", Action::"payment.delete"]"#,
    );
    assert_ne!(
        &widened_policies,
        compiled.policies(),
        "counterexample injection failed"
    );
    assert!(
        !subset_violations(&graph, &widened_policies, &widened_schema).is_empty(),
        "the subset gate failed to catch an undeclared action"
    );
}

#[test]
fn compilation_is_deterministic_and_the_digest_is_exact() {
    let graph = graph_of(MANIFEST);
    let first = CompiledPolicy::compile(&graph).expect("compilation failed");
    let second = CompiledPolicy::compile(&graph).expect("compilation failed");
    assert_eq!(first, second);
    assert_eq!(first.digest(), second.digest());
    // The digest is the documented framing: sha256 over the length-prefixed
    // policy and schema texts. Reimplemented here, it must match exactly.
    let mut hasher = Sha256::new();
    hasher.update(b"sovereign-compiled-policy-v1\n");
    hasher.update(first.policies().len().to_le_bytes());
    hasher.update(first.policies().as_bytes());
    hasher.update(first.schema().len().to_le_bytes());
    hasher.update(first.schema().as_bytes());
    let expected: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(first.digest(), expected);
    // Different authority, different digest.
    let other = graph_of(&MANIFEST.replace("\"limit\": 64", "\"limit\": 32"));
    assert_ne!(
        CompiledPolicy::compile(&other)
            .expect("compilation failed")
            .digest(),
        first.digest()
    );
}

#[test]
fn semantically_equivalent_manifests_compile_identically() {
    // The #20 equivalence: reordered, renamed declarations. The compiler
    // inherits it: identical compiled artifacts and digests.
    let reordered = r#"{
        "version": 1,
        "workload": "payments",
        "capabilities": [
            { "name": "renamed-ping", "operation": "payment.ping",
              "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
              "constraints": [] },
            { "name": "renamed-read", "operation": "payment.read",
              "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
              "constraints": [ { "kind": "max_request_bytes", "limit": 4096 } ] },
            { "name": "renamed-create", "operation": "payment.create",
              "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
              "constraints": [ { "kind": "max_request_bytes", "limit": 64 } ] }
        ]
    }"#;
    assert_eq!(
        CompiledPolicy::compile(&graph_of(MANIFEST)).expect("compilation failed"),
        CompiledPolicy::compile(&graph_of(reordered)).expect("compilation failed"),
        "equivalent declarations compiled differently"
    );
}

#[test]
fn schema_context_attributes_are_optional_only_when_some_edge_is_unconstrained() {
    // payment.ping has no constraints, so request_bytes is OPTIONAL for it;
    // payment.create and payment.read constrain it, so it stays required
    // there. A required attribute on a mixed action would narrow requests
    // out of the unconstrained edge's authority (the gateway sends one
    // uniform context shape, so every action declares the union of fields).
    let compiled = CompiledPolicy::compile(&graph_of(MANIFEST)).expect("compilation failed");
    let schema: Value = serde_json::from_str(compiled.schema()).expect("schema json");
    for (operation, required) in [
        ("payment.create", true),
        ("payment.read", true),
        ("payment.ping", false),
    ] {
        let attribute = &schema[""]["actions"][operation]["appliesTo"]["context"]["attributes"]["request_bytes"];
        let actual = attribute.get("required").and_then(Value::as_bool);
        let expected = if required { Some(true) } else { Some(false) };
        assert_eq!(
            actual, expected,
            "request_bytes required-ness wrong for {operation}"
        );
    }
}

#[test]
fn every_declared_edge_appears_in_the_compiled_policy() {
    let graph = graph_of(MANIFEST);
    let compiled = CompiledPolicy::compile(&graph).expect("compilation failed");
    for (index, edge) in graph.entries().iter().enumerate() {
        assert!(
            compiled
                .policies()
                .contains(&format!("@id(\"edge-{index}\")")),
            "missing permit for edge {index}"
        );
        assert!(
            compiled.policies().contains(edge.operation().as_str()),
            "missing operation {}",
            edge.operation().as_str()
        );
        assert!(
            compiled.policies().contains(&format!(
                "{}:{}:{}",
                edge.resource().namespace(),
                edge.resource().owner(),
                edge.resource().name()
            )),
            "missing resource for edge {index}"
        );
    }
}
