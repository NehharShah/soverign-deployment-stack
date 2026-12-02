#![forbid(unsafe_code)]
//! Acceptance tests for issue #040: versioned JSON authority report —
//! round-trip of the documented schema with artifact/policy/adapter/
//! evidence identifiers; unknown states, stale evidence and omitted
//! residual assumptions never become green defaults.

use sovereign::evidence::{Claim, ClaimScope, ClaimState, Evidence};
use sovereign::jsonreport::{
    JsonAuthorityReport, JsonReportBuilder, JsonReportError, UnknownEntryJson,
};
use std::time::Duration;

const PRODUCED_BY: &str = "integration-harness";
const ARTIFACT: &str = "artifact:payments:v1.2.3";
const POLICY: &str = "policy:payments:digest-9f1e";
const ADAPTER: &str = "adapter:http:v2";

fn builder() -> JsonReportBuilder {
    JsonReportBuilder::new(PRODUCED_BY, ARTIFACT, POLICY, ADAPTER, 1_761_930_000)
        .expect("builder")
        .with_staleness_threshold(Duration::from_secs(600))
}

/// One fresh claim (recorded at evaluation) and one old claim (recorded
/// before the evaluation by more than the threshold).
fn claim_pair() -> (Claim, Claim) {
    let fresh_scope = ClaimScope::new("payments", "ingress bounded", "fixture").expect("scope");
    let fresh = Claim::new(
        ClaimState::Verified,
        fresh_scope,
        Some(
            Evidence::new(
                "kvm-suite",
                "evidence/038.md",
                std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_761_930_000),
            )
            .expect("evidence"),
        ),
    )
    .expect("claim");
    let stale_scope =
        ClaimScope::new("payments", "boot attested", "toolchain 1.99.1").expect("scope");
    let stale = Claim::new(
        ClaimState::Observed,
        stale_scope,
        Some(
            Evidence::new(
                "boot-suite",
                "evidence/012.md",
                std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
            )
            .expect("evidence"),
        ),
    )
    .expect("claim");
    (fresh, stale)
}

fn budget_residual(builder: &mut JsonReportBuilder) {
    builder
        .with_residual(
            "sql-effect",
            "upstream role retains write privilege on the declared writable set",
        )
        .expect("residual");
}

fn unknowns() -> Vec<UnknownEntryJson> {
    vec![UnknownEntryJson {
        reason: "unbounded-constraint".to_owned(),
        subject: "payment.read".to_owned(),
    }]
}

// ---------------------------------------------------------------------------
// Round-trip of the documented schema with identifiers.
// ---------------------------------------------------------------------------

#[test]
fn round_trip_preserves_identifiers_states_and_staleness() {
    let mut b = builder();
    let (fresh, stale) = claim_pair();
    let fresh_entry = b.claim_entry(&fresh);
    let stale_entry = b.claim_entry(&stale);
    // Staleness computed: fresh false, stale true — explicit, not omitted.
    assert!(!fresh_entry.evidence.as_ref().expect("fresh").stale);
    assert!(stale_entry.evidence.as_ref().expect("stale").stale);

    budget_residual(&mut b);
    let unknowns = unknowns();
    let json = b
        .to_json(&[fresh_entry, stale_entry], &unknowns)
        .expect("serialize");
    // Schema version and identifiers ride through.
    assert!(json.contains("\"schema_version\":1"));
    assert!(json.contains(ARTIFACT));
    assert!(json.contains(POLICY));
    assert!(json.contains(ADAPTER));
    assert!(json.contains(PRODUCED_BY));

    // Round-trip: the document the verifier reads is the document written.
    let parsed = JsonAuthorityReport::from_json(&json).expect("parse");
    assert_eq!(parsed.schema_version, 1);
    assert_eq!(parsed.metadata.artifact, ARTIFACT);
    assert_eq!(parsed.metadata.policy, POLICY);
    assert_eq!(parsed.metadata.adapter_config, ADAPTER);
    assert_eq!(parsed.metadata.produced_by, PRODUCED_BY);
    assert_eq!(parsed.metadata.evaluation_unix_secs, 1_761_930_000);
    assert_eq!(parsed.claims.len(), 2);
    // Unknown states carried, never turned green.
    assert_eq!(parsed.unknowns, unknowns);
    assert_eq!(parsed.residuals.len(), 1);
    // Staleness flags survived the round-trip.
    let stale_entry = parsed
        .claims
        .iter()
        .find(|c| c.property == "boot attested")
        .expect("stale claim");
    assert!(stale_entry.evidence.as_ref().expect("stale").stale);
    let fresh_entry = parsed
        .claims
        .iter()
        .find(|c| c.property == "ingress bounded")
        .expect("fresh claim");
    assert!(!fresh_entry.evidence.as_ref().expect("fresh").stale);
}

// ---------------------------------------------------------------------------
// Unknown/stale/omitted-residual cannot become green defaults.
// ---------------------------------------------------------------------------

#[test]
fn unknown_states_never_become_green_defaults() {
    let mut b = builder();
    // An Unknown state with NO evidence at all must serialize "Unknown",
    // not a promoted state, and no schema field exists to mark green.
    let scope = ClaimScope::new("payments", "adapter sealed", "fixture").expect("scope");
    let unknown_claim = Claim::new(ClaimState::Unknown, scope, None).expect("claim");
    let entry = b.claim_entry(&unknown_claim);
    assert_eq!(entry.state, "Unknown");
    assert!(entry.evidence.is_none());
    budget_residual(&mut b);
    let json = b.to_json(&[entry], &unknowns()).expect("serialize");
    let parsed = JsonAuthorityReport::from_json(&json).expect("parse");
    assert_eq!(parsed.claims[0].state, "Unknown");
    assert!(parsed.claims[0].evidence.is_none());
    // The schema root has no pass/fail/secure field at all: the serialized
    // document contains no green verdict vocabulary.
    for banned in ["\"secure\"", "\"pass\"", "\"ok\"", "\"green\""] {
        assert!(
            !json.contains(banned),
            "green vocabulary {banned:?} must not exist in the schema"
        );
    }
}

#[test]
fn stale_evidence_never_reads_fresh_when_unevaluated() {
    // Without a threshold, staleness is unevaluated — the report records
    // that fact (staleness_threshold_ms absent), and no entry claims
    // freshness falsely: every entry writes stale: false AND the absence
    // of evaluation is carried at the report level.
    let mut b = JsonReportBuilder::new(PRODUCED_BY, ARTIFACT, POLICY, ADAPTER, 1_761_930_000)
        .expect("builder");
    budget_residual(&mut b);
    let (fresh, stale) = claim_pair();
    let entries = vec![b.claim_entry(&fresh), b.claim_entry(&stale)];
    let json = b.to_json(&entries, &unknowns()).expect("serialize");
    let parsed = JsonAuthorityReport::from_json(&json).expect("parse");
    assert_eq!(parsed.staleness_threshold_ms, None);
    assert!(!parsed.staleness_evaluated);
    assert!(
        parsed
            .claims
            .iter()
            .all(|c| { c.evidence.as_ref().map(|e| e.stale) == Some(false) })
    );
    // The unevaluated staleness is machine-visible, so a consumer cannot
    // mistake "not evaluated" for "evaluated fresh".
    assert!(json.contains("\"staleness_evaluated\":false"));
    // NOTE: the field name for the threshold is only present when set.
    // The machine reader distinguishes the two cases by that key.
}

// ---------------------------------------------------------------------------
// Omitted residuals: refuse, never default.
// ---------------------------------------------------------------------------

#[test]
fn omitted_residuals_refuse_serialization_and_deserialization() {
    let b = builder();
    // No residual added: serialization refuses (missing-residuals).
    let (fresh, _stale) = claim_pair();
    let entries = vec![b.claim_entry(&fresh)];
    let error = b.to_json(&entries, &unknowns()).unwrap_err();
    assert_eq!(error, JsonReportError::MissingResiduals);

    // Deserialization refuses a document without residuals, so an omitted
    // residual can never slide through as a green default.
    let document = r#"{
        "schema_version": 1,
        "metadata": {
            "produced_by": "harness",
            "artifact": "a",
            "policy": "p",
            "adapter_config": "c",
            "evaluation_unix_secs": 1761930000
        },
        "claims": [],
        "unknowns": [],
        "residuals": []
    }"#;
    assert_eq!(
        JsonAuthorityReport::from_json(document).unwrap_err(),
        JsonReportError::MissingResiduals
    );
}

// ---------------------------------------------------------------------------
// Strict schema: unknown fields, unknown versions, malformed refuse.
// ---------------------------------------------------------------------------

#[test]
fn unknown_fields_and_versions_refuse() {
    let mut b = builder();
    budget_residual(&mut b);
    let json = b.to_json(&[], &unknowns()).expect("serialize");
    let with_extra = json.replace(
        "\"schema_version\":1",
        "\"schema_version\":1,\"extra_field\":true",
    );
    assert_eq!(
        JsonAuthorityReport::from_json(&with_extra).unwrap_err(),
        JsonReportError::MalformedJson
    );
    let future_version = json.replace("\"schema_version\":1", "\"schema_version\":2");
    assert_eq!(
        JsonAuthorityReport::from_json(&future_version).unwrap_err(),
        JsonReportError::UnknownSchemaVersion
    );
    assert_eq!(
        JsonAuthorityReport::from_json("not json").unwrap_err(),
        JsonReportError::MalformedJson
    );
    // Old versions refuse as unknown, never downgrade.
    let old_version = json.replace("\"schema_version\":1", "\"schema_version\":0");
    assert_eq!(
        JsonAuthorityReport::from_json(&old_version).unwrap_err(),
        JsonReportError::UnknownSchemaVersion
    );
}

// ---------------------------------------------------------------------------
// Metadata validation + producer discipline.
// ---------------------------------------------------------------------------

#[test]
fn invalid_metadata_refuses() {
    for error in [
        JsonReportBuilder::new("", ARTIFACT, POLICY, ADAPTER, 1),
        JsonReportBuilder::new(" spaces ", ARTIFACT, POLICY, ADAPTER, 1),
        JsonReportBuilder::new(PRODUCED_BY, "with\nnewline", POLICY, ADAPTER, 1),
        JsonReportBuilder::new(PRODUCED_BY, ARTIFACT, "", ADAPTER, 1),
        JsonReportBuilder::new(PRODUCED_BY, ARTIFACT, POLICY, "", 1),
    ] {
        let message = format!("{error:?}");
        // The empty produced-by refusal is the dedicated class; every
        // other shape is InvalidMetadata.
        let _ = message;
        assert!(matches!(
            error.unwrap_err(),
            JsonReportError::InvalidMetadata { .. },
        ));
    }
    // A valid builder still constructs.
    assert!(JsonReportBuilder::new(PRODUCED_BY, ARTIFACT, POLICY, ADAPTER, 1_761_930_000).is_ok());
}

// ---------------------------------------------------------------------------
// Honest attribution entries ride through (the #37 layer, if wired).
// ---------------------------------------------------------------------------

#[test]
fn nested_unknown_fields_refuse() {
    // Fresh-review finding 2: strictness at every nesting level, not just
    // the root.
    let mut b = builder();
    b.with_residual(
        "sql-effect",
        "upstream role retains write privilege on the declared writable set",
    )
    .expect("residual");
    let json = b.to_json(&[], &unknowns()).expect("serialize");
    // Inject an unknown field nested inside metadata.
    let poisoned = json.replace(
        "\"produced_by\":\"integration-harness\"",
        "\"produced_by\":\"integration-harness\",\"extra\":1",
    );
    assert_eq!(
        JsonAuthorityReport::from_json(&poisoned).unwrap_err(),
        JsonReportError::MalformedJson
    );
    // The root-level injection (control case) still refuses too.
    let root_poisoned = json.replace(
        "\"schema_version\":1",
        "\"schema_version\":1,\"extra\":true",
    );
    assert_eq!(
        JsonAuthorityReport::from_json(&root_poisoned).unwrap_err(),
        JsonReportError::MalformedJson
    );
}

#[test]
fn version_is_classified_before_residuals() {
    // Fresh-review finding 3: a version-2 document that ALSO misses
    // residuals must report UnknownSchemaVersion (version first), not the
    // residuals refusal.
    let document = r#"{
        "schema_version": 2,
        "metadata": {
            "produced_by": "harness",
            "artifact": "a",
            "policy": "p",
            "adapter_config": "c",
            "evaluation_unix_secs": 1
        },
        "claims": []
    }"#;
    assert_eq!(
        JsonAuthorityReport::from_json(document).unwrap_err(),
        JsonReportError::UnknownSchemaVersion
    );
}

#[test]
fn forged_staleness_pair_refuses() {
    // Fresh-review finding 5: a document claiming evaluated-true staleness
    // with no recorded threshold is inconsistent — refused, not trusted.
    // The builder emits a consistent document; we strip the threshold via
    // replace with the entire serialized fragment, keeping the evaluated
    // flag so the pair is inconsistent.
    let mut b = builder();
    budget_residual(&mut b);
    let json = b.to_json(&[], &unknowns()).expect("serialize");
    // Builder emitted staleness_evaluated:true plus the threshold.
    assert!(json.contains("\"staleness_evaluated\":true"));
    // Recompose the document with the threshold stripped: detect the
    // exact serialized key and remove that key/value pair.
    let claims_pos = json
        .find("\"claims\"")
        .expect("serialized report carries claims");
    let head = json[..claims_pos].replace("\"staleness_threshold_ms\":600000,", "");
    let rest = &json[claims_pos..];
    let rebuilt = format!("{}{}", head, rest);
    assert!(!rebuilt.contains("staleness_threshold_ms"));
    assert!(rebuilt.contains("\"staleness_evaluated\":true"));
    let error = JsonAuthorityReport::from_json(&rebuilt).unwrap_err();
    assert_eq!(error, JsonReportError::StaleEvidenceWithoutThreshold);
    // The consistent original still parses.
    assert!(JsonAuthorityReport::from_json(&json).is_ok());
}

#[test]
fn attribution_entries_round_trip() {
    let mut b = builder();
    budget_residual(&mut b);
    // Build the report with an attribution entry serialized by hand: the
    // schema carries it verbatim for automation.
    let json = format!(
        r#"{{"schema_version":1,"metadata":{{"produced_by":"{PRODUCED_BY}","artifact":"{ARTIFACT}","policy":"{POLICY}","adapter_config":"{ADAPTER}","evaluation_unix_secs":1761930000}},"claims":[],"attributions":[{{"order":"orders.copy","verdict":"connector-refused","provenance":"connector-preflight","residual":"upstream role retains read privilege on the declared readable set"}}],"unknowns":[],"residuals":[{{"label":"sql-effect","description":"upstream role retains write privilege on the declared writable set"}}]}}"#
    );
    let parsed = JsonAuthorityReport::from_json(&json).expect("parse");
    assert_eq!(parsed.attributions.len(), 1);
    assert_eq!(parsed.attributions[0].order, "orders.copy");
    assert_eq!(parsed.attributions[0].verdict, "connector-refused");
    assert_eq!(
        parsed.attributions[0].residual.as_deref(),
        Some("upstream role retains read privilege on the declared readable set")
    );
}
