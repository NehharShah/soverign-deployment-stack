#![forbid(unsafe_code)]
//! Acceptance tests for issue #22: compiling the authority graph must never
//! widen the declared authority. The bounded corpus checks every generated
//! decision against a fail-closed reference of the source semantics; widened
//! counterexamples (a dropped constraint, a flipped comparison on the
//! response arm, and an undeclared action with a matching widened schema)
//! prove the subset gate can actually fail.

use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityUid, PolicySet, Request, Schema,
};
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
          "constraints": [] },
        { "name": "capture", "operation": "payment.capture",
          "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
          "constraints": [ { "kind": "max_response_bytes", "limit": 256 } ] },
        { "name": "report-constrained", "operation": "payment.report",
          "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
          "constraints": [ { "kind": "max_request_bytes", "limit": 64 } ] },
        { "name": "report-open", "operation": "payment.report",
          "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
          "constraints": [] }
    ]
}"#;

fn graph_of(text: &str) -> AuthorityGraph {
    let manifest = Manifest::parse(text.as_bytes()).expect("fixture manifest");
    AuthorityGraph::of(&manifest)
}

/// One corpus request: the exact triple plus a context with the two known
/// fields (present or absent) and an optional unknown attribute.
#[derive(Clone, Debug)]
struct Requested {
    workload: &'static str,
    operation: &'static str,
    resource: (&'static str, &'static str, &'static str),
    request_bytes: Option<i64>,
    response_bytes: Option<i64>,
    unknown_attribute: bool,
}

fn request(
    operation: &'static str,
    resource: (&'static str, &'static str, &'static str),
    request_bytes: Option<i64>,
    response_bytes: Option<i64>,
    unknown_attribute: bool,
) -> Requested {
    Requested {
        workload: "payments",
        operation,
        resource,
        request_bytes,
        response_bytes,
        unknown_attribute,
    }
}

impl Requested {
    fn context(&self) -> Value {
        let mut context = json!({});
        if let Some(bytes) = self.request_bytes {
            context["request_bytes"] = json!(bytes);
        }
        if let Some(bytes) = self.response_bytes {
            context["response_bytes"] = json!(bytes);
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
                let value = match field {
                    "request_bytes" => request.request_bytes,
                    _ => request.response_bytes,
                };
                value.is_some_and(|value| value <= limit as i64)
            })
            && graph.workload().as_str() == request.workload
    })
}

/// An evaluator bound to one policy set (real or counterexample). Schema-
/// validated requests, exactly as the gateway will make them; any
/// construction, validation or evaluation error denies (fail closed), so a
/// broken artifact can only narrow, never widen — and the narrowing check
/// below reports even that.
struct Evaluator {
    schema: Schema,
    policies: PolicySet,
    entities: Entities,
}

impl Evaluator {
    fn new(policies: &str, schema: &str) -> Option<Self> {
        Some(Self {
            schema: Schema::from_json_str(schema).ok()?,
            policies: policies.parse().ok()?,
            entities: Entities::from_json_str("[]", None).ok()?,
        })
    }

    fn allows(&self, request: &Requested) -> bool {
        let (principal, action, resource): (EntityUid, EntityUid, EntityUid) = match (
            format!(r#"Workload::"{}""#, request.workload).parse(),
            format!(r#"Action::"{}""#, request.operation).parse(),
            format!(r#"Resource::"{}""#, request.resource_eid()).parse(),
        ) {
            (Ok(principal), Ok(action), Ok(resource)) => (principal, action, resource),
            _ => return false,
        };
        let context =
            match Context::from_json_value(request.context(), Some((&self.schema, &action))) {
                Ok(context) => context,
                Err(_) => return false,
            };
        let cedar_request =
            match Request::new(principal, action, resource, context, Some(&self.schema)) {
                Ok(request) => request,
                Err(_) => return false,
            };
        let response =
            Authorizer::new().is_authorized(&cedar_request, &self.policies, &self.entities);
        response.decision() == Decision::Allow && response.diagnostics().errors().next().is_none()
    }
}

/// The bounded corpus: boundary values at and beyond every declared limit on
/// BOTH constraint kinds (including a negative boundary), absent fields,
/// unknown attributes, wrong-scope requests, and an undeclared operation.
/// The mixed payment.report operation (one constrained edge, one open edge)
/// exercises same-operation schema required-ness and guarded access.
fn corpus() -> Vec<Requested> {
    let at = ("payments", "account-a", "intents");
    let wrong_resource = ("payments", "account-b", "intents");
    let request_ops = [
        "payment.create",
        "payment.read",
        "payment.ping",
        "payment.report",
    ];
    let all_ops = [
        "payment.create",
        "payment.read",
        "payment.ping",
        "payment.capture",
        "payment.report",
    ];
    let mut requests = Vec::new();
    for bytes in [-1, 0, 63, 64, 65, 4095, 4096, 4097] {
        for operation in request_ops {
            requests.push(request(operation, at, Some(bytes), None, false));
        }
    }
    for bytes in [-1, 255, 256, 257] {
        requests.push(request("payment.capture", at, None, Some(bytes), false));
    }
    // Optional union field present on the response-constrained action, and
    // every field absent across all operations.
    requests.push(request("payment.capture", at, Some(1), None, false));
    for operation in all_ops {
        requests.push(request(operation, at, None, None, false));
        requests.push(request(operation, at, Some(1), None, true));
        requests.push(request(operation, wrong_resource, Some(1), None, false));
        requests.push(Requested {
            workload: "billing",
            operation,
            resource: at,
            request_bytes: Some(1),
            response_bytes: None,
            unknown_attribute: false,
        });
    }
    requests.push(request("payment.delete", at, Some(1), None, false));
    requests
}

const CORPUS_SIZE: usize = 58;

/// The subset gate (INV-011): every request the compiled policy allows must be
/// allowed by the declared authority. Returns the widened requests.
fn subset_violations(graph: &AuthorityGraph, policies: &str, schema: &str) -> Vec<Requested> {
    let Some(evaluator) = Evaluator::new(policies, schema) else {
        return corpus(); // an unparseable artifact fails everything loudly
    };
    corpus()
        .into_iter()
        .filter(|request| evaluator.allows(request) && !source_allows(graph, request))
        .collect()
}

#[test]
fn compiled_decisions_are_a_subset_of_the_declared_authority() {
    let corpus = corpus();
    assert_eq!(
        corpus.len(),
        CORPUS_SIZE,
        "the corpus drifted; update the documented count"
    );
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
    let evaluator =
        Evaluator::new(compiled.policies(), compiled.schema()).expect("evaluation setup");
    let narrowed: Vec<String> = corpus
        .iter()
        .filter(|request| !evaluator.allows(request) && source_allows(&graph, request))
        .map(|request| {
            format!(
                "{:?}",
                (
                    request.operation,
                    request.request_bytes,
                    request.response_bytes,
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

    // Counterexample 1: a compiler bug that drops a declared constraint
    // (the request-bytes arm). The schema is unchanged.
    let dropped = compiled.policies().replace(
        "context has \"request_bytes\" && context.request_bytes <= 64 }",
        "true }",
    );
    assert_ne!(
        &dropped,
        compiled.policies(),
        "counterexample injection failed"
    );
    assert!(
        !subset_violations(&graph, &dropped, compiled.schema()).is_empty(),
        "the subset gate failed to catch a dropped request-bytes constraint"
    );

    // Counterexample 2: a compiler bug that flips the comparison on the
    // response-bytes arm (>= instead of <=) — the widening sensitivity of the
    // second constraint kind must be covered, not just the first.
    let flipped = compiled.policies().replace(
        "context.response_bytes <= 256",
        "context.response_bytes >= 256",
    );
    assert_ne!(
        &flipped,
        compiled.policies(),
        "counterexample injection failed"
    );
    assert!(
        !subset_violations(&graph, &flipped, compiled.schema()).is_empty(),
        "the subset gate failed to catch a flipped response-bytes comparison"
    );

    // Counterexample 3: a compiler bug that widens the action AND emits a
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
fn mixed_same_operation_edges_keep_their_schema_requiredness_in_any_order() {
    // Two edges of one operation: one constrained, one open. Schema
    // required-ness is the AND over both edges, so request_bytes must be
    // OPTIONAL for payment.report — a required attribute would narrow the
    // open edge, and the declaration order must not matter.
    let reversed = r#"{
        "version": 1,
        "workload": "payments",
        "capabilities": [
            { "name": "report-open", "operation": "payment.report",
              "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
              "constraints": [] },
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
              "constraints": [ { "kind": "max_response_bytes", "limit": 256 } ] },
            { "name": "report-constrained", "operation": "payment.report",
              "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
              "constraints": [ { "kind": "max_request_bytes", "limit": 64 } ] }
        ]
    }"#;
    let first = CompiledPolicy::compile(&graph_of(MANIFEST)).expect("compilation failed");
    let second = CompiledPolicy::compile(&graph_of(reversed)).expect("compilation failed");
    assert_eq!(
        first, second,
        "declaration order changed the compiled artifact"
    );
    let schema: Value = serde_json::from_str(first.schema()).expect("schema json");
    let required = schema[""]["actions"]["payment.report"]["appliesTo"]["context"]["attributes"]["request_bytes"]
        .get("required")
        .and_then(Value::as_bool);
    assert_eq!(
        required,
        Some(false),
        "mixed action must not require the field"
    );
}

#[test]
fn the_fail_closed_parse_back_is_observable() {
    // The verifier rejects corrupt artifacts rather than returning them; this
    // is the same path compile() runs on its own output.
    let schema = CompiledPolicy::compile(&graph_of(MANIFEST))
        .expect("compilation failed")
        .schema()
        .to_owned();
    let policies = CompiledPolicy::compile(&graph_of(MANIFEST))
        .expect("compilation failed")
        .policies()
        .to_owned();
    assert!(CompiledPolicy::verify_artifacts("permit (principal == ", &schema).is_err());
    assert!(CompiledPolicy::verify_artifacts(&policies, "{ not json").is_err());
    assert!(CompiledPolicy::verify_artifacts(&policies, &schema).is_ok());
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
fn schema_context_attributes_are_optional_only_when_some_edge_is_unconstrained() {
    // payment.ping has no constraints and payment.report is mixed, so
    // request_bytes is optional for both; the constrained actions require
    // their field. response_bytes is required only for payment.capture.
    let compiled = CompiledPolicy::compile(&graph_of(MANIFEST)).expect("compilation failed");
    let schema: Value = serde_json::from_str(compiled.schema()).expect("schema json");
    let cases = [
        ("payment.create", "request_bytes", true),
        ("payment.read", "request_bytes", true),
        ("payment.ping", "request_bytes", false),
        ("payment.report", "request_bytes", false),
        ("payment.capture", "request_bytes", false),
        ("payment.capture", "response_bytes", true),
        ("payment.create", "response_bytes", false),
    ];
    for (operation, field, required) in cases {
        let actual = schema[""]["actions"][operation]["appliesTo"]["context"]["attributes"][field]
            .get("required")
            .and_then(Value::as_bool);
        assert_eq!(
            actual,
            Some(required),
            "{field} required-ness wrong for {operation}"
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
