#![forbid(unsafe_code)]
//! The authority-graph compiler: declared authority to effective policy.
//!
//! Compiling is exact by construction: every emitted `permit` corresponds to
//! exactly one declared edge of the [`crate::graph::AuthorityGraph`], with exact
//! `==` scope constraints and a `when` conjunction carrying each declared
//! payload limit. The obligation Authority(compiled) ⊆ Authority(declared)
//! (INV-011) is enforced outside this module by the subset harness in
//! `tests/issue_022.rs`, including widened counterexamples that must fail.
//!
//! A compiled policy is a **declaration artifact**: nothing in this module
//! evaluates, admits, or grants runtime authority (ADR-0004, INV-014).
//! The emitted policy set is parsed back before it is returned (fail-closed
//! emission, INV-005): output that the selected engine cannot parse is an
//! error, never silently emitted.

use crate::authority::{Constraint, Resource, Workload};
use crate::graph::AuthorityGraph;

use sha2::{Digest as _, Sha256};

/// Compilation failed; no policy is emitted. Invalid input is impossible at
/// this layer (the graph is already validated), so failures are structural:
/// emitted text the engine refuses to parse. Unsupported constraint kinds
/// cannot occur at runtime — the compiler matches the closed kind set
/// exhaustively, and a future kind fails the build until the compiler and
/// its subset harness are extended (INV-005/011).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompileError {
    reason: String,
}

impl std::fmt::Display for CompileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the compiled policy was rejected by the engine: {}",
            self.reason
        )
    }
}

impl std::error::Error for CompileError {}

/// The compiled effective policy of one authority graph.
///
/// Constructing one directly is impossible; compilation is the only entry
/// point, so no compiled policy exists that the parser has not verified:
/// ```compile_fail
/// use sovereign::compile::CompiledPolicy;
/// let policy = CompiledPolicy { policies: String::new(), schema: String::new(), digest: String::new() };
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledPolicy {
    policies: String,
    schema: String,
    digest: String,
}

/// Cedar field names for the closed constraint kind set. The mapping is
/// total and exact; extending [`Constraint`] forces this match to change.
fn constraint_field(constraint: &Constraint) -> (&'static str, u64) {
    match constraint {
        Constraint::MaxRequestBytes(limit) => ("request_bytes", limit.get()),
        Constraint::MaxResponseBytes(limit) => ("response_bytes", limit.get()),
    }
}

/// Deterministic, unambiguous entity ids. Emission is string interpolation, so
/// its safety rests on the #8 identifier charset — ASCII alphanumerics plus
/// `.`, `_`, `-` only: no quotes, no backslashes, no `:` — which makes the
/// resource separator below unambiguous and blocks any string-injection path
/// into the emitted policy. Relaxing identifier validation breaks this
/// function's invariant visibly here.
fn resource_eid(resource: &Resource) -> String {
    format!(
        "{}:{}:{}",
        resource.namespace(),
        resource.owner(),
        resource.name()
    )
}

fn permit(edge_index: usize, workload: &Workload, edge: &crate::graph::Entry) -> String {
    let mut text = format!(
        "@id(\"edge-{edge_index}\")\npermit (\n    principal == Workload::\"{}\",\n    action == Action::\"{}\",\n    resource == Resource::\"{}\"\n)",
        workload.as_str(),
        edge.operation().as_str(),
        resource_eid(edge.resource()),
    );
    if !edge.constraints().is_empty() {
        // Guarded access: a field the action's schema marks optional (because
        // a sibling edge leaves it unconstrained) must not be accessed
        // unguarded — strict validation rejects that, and unguarded access
        // would be the wrong semantics anyway. The guard is exact: an absent
        // field denies this edge, and the unconstrained sibling edge still
        // allows the request.
        let conjunction = edge
            .constraints()
            .iter()
            .map(|constraint| {
                let (field, limit) = constraint_field(constraint);
                format!("context has \"{field}\" && context.{field} <= {limit}")
            })
            .collect::<Vec<_>>()
            .join(" && ");
        text.push_str(&format!("\nwhen {{ {conjunction} }}"));
    }
    text.push_str(";\n");
    text
}

/// The Cedar JSON schema for the emitted policies. Every action declares the
/// UNION of context fields used anywhere in the graph, because the gateway
/// sends one uniform context shape; an attribute is required only when every
/// edge of that action constrains it. A required attribute on a mixed action
/// would narrow requests out of an unconstrained edge's authority, and an
/// absent attribute on a constrained edge's action fails closed there.
fn schema_for(graph: &AuthorityGraph) -> String {
    use std::collections::BTreeMap;
    // All constraint fields used anywhere: the uniform gateway context shape.
    let mut all_fields: Vec<&'static str> = Vec::new();
    for edge in graph.entries() {
        for constraint in edge.constraints() {
            let (field, _) = constraint_field(constraint);
            if !all_fields.contains(&field) {
                all_fields.push(field);
            }
        }
    }
    let mut actions: BTreeMap<&str, BTreeMap<&'static str, bool>> = BTreeMap::new();
    for edge in graph.entries() {
        let operation = edge.operation().as_str();
        let required = actions
            .entry(operation)
            .or_insert_with(|| all_fields.iter().map(|field| (*field, true)).collect());
        // Required-ness is the AND over ALL edges of the action: a field stays
        // required only if every edge constrains it. Only false is ever
        // written after initialisation, so no edge ordering can flip another
        // edge's constraint away (last-write-wins here would silently narrow
        // the unconstrained edge or fail strict validation).
        for field in &all_fields {
            if !edge
                .constraints()
                .iter()
                .any(|constraint| constraint_field(constraint).0 == *field)
            {
                required.insert(field, false);
            }
        }
    }
    let actions_json: Vec<String> = actions
        .iter()
        .map(|(operation, required)| {
            let fields = if all_fields.is_empty() {
                String::from("{}")
            } else {
                format!(
                    "{{ {} }}",
                    required
                        .iter()
                        .map(|(field, required)| {
                            format!(
                                "\"{field}\": {{ \"type\": \"Long\", \"required\": {} }}",
                                if *required { "true" } else { "false" }
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            };
            format!(
                "\"{operation}\": {{ \"appliesTo\": {{ \"principalTypes\": [\"Workload\"], \"resourceTypes\": [\"Resource\"], \"context\": {{ \"type\": \"Record\", \"attributes\": {fields} }} }} }}"
            )
        })
        .collect::<Vec<_>>();
    format!(
        "{{\n  \"\": {{\n    \"entityTypes\": {{\n      \"Workload\": {{ \"memberOfTypes\": [], \"shape\": {{ \"type\": \"Record\", \"attributes\": {{}} }} }},\n      \"Resource\": {{ \"memberOfTypes\": [], \"shape\": {{ \"type\": \"Record\", \"attributes\": {{}} }} }}\n    }},\n    \"actions\": {{\n{}\n    }}\n  }}\n}}",
        actions_json.join(",\n")
    )
}

impl CompiledPolicy {
    /// Compile one authority graph. The emitted policy set and schema are
    /// parsed back by the selected engine before being returned; text the
    /// engine rejects is a [`CompileError`], never silently emitted.
    pub fn compile(graph: &AuthorityGraph) -> Result<Self, CompileError> {
        let mut policies = String::new();
        for (index, edge) in graph.entries().iter().enumerate() {
            policies.push_str(&permit(index, graph.workload(), edge));
        }
        let schema = schema_for(graph);
        cedar_verify(&policies, &schema)?;
        Ok(Self {
            digest: digest_of(&policies, &schema),
            policies,
            schema,
        })
    }

    /// The Cedar policy-set text. A declaration artifact, not authority.
    pub fn policies(&self) -> &str {
        &self.policies
    }

    /// The Cedar JSON schema text for the emitted policies.
    pub fn schema(&self) -> &str {
        &self.schema
    }

    /// The exact SHA-256 digest of the emitted artifacts: hex(sha256 over
    /// the length-prefixed policy and schema texts). Identical graphs — and
    /// semantically equivalent manifests, via graph equality — digest
    /// identically.
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// Verify externally produced policy and schema text with the selected
    /// engine, exactly as `compile` verifies its own output. Intended for
    /// load-time re-verification of digested artifacts by the future gateway;
    /// rejected text is an error, never accepted silently (INV-005).
    pub fn verify_artifacts(policies: &str, schema: &str) -> Result<(), CompileError> {
        cedar_verify(policies, schema)
    }
}

/// Unambiguous digest framing: each artifact is length-prefixed so no
/// concatenation ambiguity can make different pairs collide.
fn digest_of(policies: &str, schema: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"sovereign-compiled-policy-v1\n");
    hasher.update(policies.len().to_le_bytes());
    hasher.update(policies.as_bytes());
    hasher.update(schema.len().to_le_bytes());
    hasher.update(schema.as_bytes());
    hex(&hasher.finalize())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Parse the emitted artifacts back with the selected engine. The engine's
/// strict schema validation must accept the policy set (fail closed).
fn cedar_verify(policies: &str, schema: &str) -> Result<(), CompileError> {
    let schema: cedar_policy::Schema =
        cedar_policy::Schema::from_json_str(schema).map_err(|error| CompileError {
            reason: format!("schema rejected: {error:?}"),
        })?;
    let parsed: cedar_policy::PolicySet = policies.parse().map_err(|error| CompileError {
        reason: format!("policy set rejected: {error:?}"),
    })?;
    let errors: Vec<String> = cedar_policy::Validator::new(schema)
        .validate(&parsed, cedar_policy::ValidationMode::Strict)
        .validation_errors()
        .map(|error| error.to_string())
        .collect();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(CompileError {
            reason: errors.join("; "),
        })
    }
}
