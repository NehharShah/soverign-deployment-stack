#![forbid(unsafe_code)]
//! Issue #21 research evaluator: runs the shared policy corpus against Cedar
//! **in-process** (the executable evidence of Rust embedding) and prints one
//! JSON report on stdout. Research tooling outside the trusted workspace: it
//! grants no authority and ships nothing.
//!
//! Fail-closed mapping (INV-005): a Cedar evaluation error, request/schema
//! validation failure, unknown attribute, wrong type or unavailable context is
//! recorded as an `error` observation and mapped to `deny`. The mapping never
//! widens an outcome, and the raw observation is kept for the report.

use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityUid, PolicyId, PolicySet, Request, Schema,
    ValidationMode, Validator,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

/// The single resource the corpus declares. A case naming any other component
/// triple addresses no declared resource; it denies without echoing the value.
const DECLARED_RESOURCE: (&str, &str, &str) = ("payments", "account-a", "intents");

fn read(path: &Path) -> Result<String, String> {
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|mut file| file.read_to_string(&mut text))
        .map(|_| text)
        .map_err(|error| format!("read {}: {error}", path.display()))
}

fn parse_json(path: &Path) -> Result<Value, String> {
    serde_json::from_str(&read(path)?).map_err(|error| format!("parse {}: {error}", path.display()))
}

fn text(value: &Value, field: &str) -> Result<String, String> {
    value
        .get(field)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("case field {field} is not a string"))
}

fn resource_uid(resource: &Value) -> Result<EntityUid, String> {
    let matches =
        |field: &str, expected: &str| resource.get(field).and_then(Value::as_str) == Some(expected);
    // Only the single declared resource has an entity; anything else addresses
    // no declared resource and denies without echoing the value.
    let id = if matches("namespace", DECLARED_RESOURCE.0)
        && matches("owner", DECLARED_RESOURCE.1)
        && matches("name", DECLARED_RESOURCE.2)
    {
        "intents"
    } else {
        "no-declared-resource"
    };
    format!(r#"Resource::"{id}""#)
        .parse()
        .map_err(|error| format!("resource uid: {error:?}"))
}

/// One corpus case evaluated against Cedar. Returns (final decision, observed
/// classification, error string, matching policy ids).
fn evaluate_case(
    case: &Value,
    id: &str,
    policies: &PolicySet,
    entities: &Entities,
    schema: &Schema,
) -> (String, String, Option<String>, Vec<String>) {
    let failure = |error: String| {
        // Fail closed: any error class is an `error` observation mapped to deny.
        (
            "deny".to_owned(),
            "error".to_owned(),
            Some(error),
            Vec::new(),
        )
    };
    let principal = match text(case, "principal")
        .ok()
        .and_then(|name| format!(r#"Workload::"{name}""#).parse::<EntityUid>().ok())
    {
        Some(uid) => uid,
        None => return failure(format!("case {id} principal is not a workload name")),
    };
    let action = match text(case, "action")
        .ok()
        .and_then(|action| format!(r#"Action::"{action}""#).parse::<EntityUid>().ok())
    {
        Some(uid) => uid,
        None => return failure(format!("case {id} action is not a name")),
    };
    let resource = match case.get("resource") {
        Some(resource) => match resource_uid(resource) {
            Ok(uid) => uid,
            Err(error) => return failure(error),
        },
        None => return failure(format!("case {id} has no resource")),
    };
    let context_value = case
        .get("context")
        .filter(|value| !value.is_null())
        .cloned()
        .unwrap_or_else(|| json!({}));
    let context = match Context::from_json_value(context_value, Some((schema, &action))) {
        Ok(context) => context,
        Err(error) => return failure(format!("case {id} context rejected: {error:?}")),
    };
    let request = match Request::new(principal, action, resource, context, Some(schema)) {
        Ok(request) => request,
        Err(error) => return failure(format!("case {id} request rejected: {error:?}")),
    };
    let response = Authorizer::new().is_authorized(&request, policies, entities);
    let matching: Vec<String> = response
        .diagnostics()
        .reason()
        .map(PolicyId::to_string)
        .collect();
    let errors: Vec<String> = response
        .diagnostics()
        .errors()
        .map(ToString::to_string)
        .collect();
    let decision = if response.decision() == Decision::Allow {
        "allow"
    } else {
        "deny"
    };
    if errors.is_empty() {
        (decision.to_owned(), decision.to_owned(), None, matching)
    } else {
        // Evaluation errors fail closed to deny and are recorded as errors.
        (
            "deny".to_owned(),
            "error".to_owned(),
            Some(errors.join("; ")),
            matching,
        )
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("cedar-eval failed: {error}");
        std::process::exit(2);
    }
}

fn run() -> Result<(), String> {
    let root = PathBuf::from(std::env::args().nth(1).expect("corpus root argument"));
    let corpus = parse_json(&root.join("cases.json"))?;
    let policy_text = read(&root.join("policy.cedar"))?;
    let schema = Schema::from_json_str(&read(&root.join("schema.json"))?)
        .map_err(|error| format!("schema: {error:?}"))?;
    let parsed: PolicySet = policy_text
        .parse()
        .map_err(|error| format!("policy: {error:?}"))?;
    // PolicySet::from_str assigns positional ids (policy0, ...); the @id
    // annotations survive as annotations, so rebuild the set with the declared
    // names. Matching-policy diagnostics then carry real capability names.
    let mut policies = PolicySet::new();
    for policy in parsed.policies() {
        let declared = policy
            .annotations()
            .find(|(name, _)| *name == "id")
            .map(|(_, value)| value)
            .ok_or_else(|| "policy has no @id annotation".to_owned())?;
        policies
            .add(policy.new_id(PolicyId::new(declared)))
            .map_err(|error| format!("policy id: {error:?}"))?;
    }
    let entities = Entities::from_json_str(&read(&root.join("entities.json"))?, Some(&schema))
        .map_err(|error| format!("entities: {error:?}"))?;

    // Analysis evidence: strict schema validation of the real policy and of a
    // deliberately violating one.
    let validation = Validator::new(schema.clone())
        .validate(&policies, ValidationMode::Strict)
        .validation_errors()
        .map(|error| error.to_string())
        .collect::<Vec<_>>();
    let bad: PolicySet = read(&root.join("bad.cedar"))?
        .parse()
        .map_err(|error| format!("bad policy: {error:?}"))?;
    let bad_errors = Validator::new(schema.clone())
        .validate(&bad, ValidationMode::Strict)
        .validation_errors()
        .map(|error| error.to_string())
        .collect::<Vec<_>>();
    // Forbidden-IO evidence: Cedar has no callable IO, so http.send must not
    // even parse.
    let http_parse_fails = read(&root.join("http.cedar")).ok().and_then(|text| {
        text.parse::<PolicySet>()
            .err()
            .map(|error| error.to_string())
    });

    let mut results: Vec<Value> = Vec::new();
    let mut classifications: BTreeMap<String, u32> = BTreeMap::new();
    let mut pass = true;
    // A missing, non-array or empty case list is a hard failure, never a green
    // empty report: the corpus itself is part of the checked contract.
    let cases = corpus
        .get("cases")
        .and_then(Value::as_array)
        .cloned()
        .ok_or_else(|| "cases.json has no cases array".to_owned())?;
    if cases.is_empty() {
        return Err("cases.json contains no cases; refusing an empty report".to_owned());
    }
    for case in &cases {
        let id = text(case, "id")?;
        let expect = text(case, "expect")?;
        let (final_decision, observed, error, matching) =
            evaluate_case(case, &id, &policies, &entities, &schema);
        *classifications.entry(observed.clone()).or_default() += 1;
        let matched = final_decision == expect;
        pass &= matched;
        results.push(json!({
            "id": id,
            "expect": expect,
            "final": final_decision,
            "observed": observed,
            "error": error,
            "matching_policies": matching,
            "matched": matched,
        }));
    }

    let report = json!({
        "engine": "cedar-policy in-process (version resolved by the harness)",
        "policy_schema_validation_errors": validation,
        "policy_validation_passed": validation.is_empty(),
        "bad_policy_rejected_by_validator": !bad_errors.is_empty(),
        "bad_policy_validation_errors": bad_errors,
        "http_parse_failure": http_parse_fails.is_some(),
        "http_parse_error": http_parse_fails,
        "case_count": cases.len(),
        "classifications": classifications,
        "cases": results,
        "all_expectations_matched": pass,
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&report).map_err(|error| error.to_string())?
    );
    // Validation of the real policy is part of the executable gate: the
    // evaluation may not run at all against a policy that fails strict
    // schema validation.
    if !pass || !validation.is_empty() {
        std::process::exit(1);
    }
    Ok(())
}
