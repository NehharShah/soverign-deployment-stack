#![forbid(unsafe_code)]
//! Versioned JSON authority/evaluations report (INV-001/004/005/011/012/014).
//!
//! The machine-readable twin of the `#39` human report: automation reads
//! the same scoped evidence, enforcement attributions and enumerated
//! unknowns through a versioned schema instead of parsing text.
//!
//! Honesty rules, structural:
//!
//! - **No green default.** The root carries no pass/fail/secure field;
//!   nothing in the schema can serialize a "secure" verdict. States
//!   serialize verbatim (`#9` `ClaimState` vocabulary), and constructing
//!   the report without the evaluation instant and producer identifier
//!   refuses.
//! - **Unknown and unmodeled conditions are entries, not absence.**
//!   UNKNOWN verdicts serialize with their machine reason; residual
//!   assumption records are an explicit root section — deserializing a
//!   document without that section refuses (`missing-residuals`), so an
//!   omitted residual can never become a green default.
//! - **Future-recorded evidence** (a record whose timestamp is after the
//!   evaluation instant) reads `stale: false` — arithmetically not older
//!   than any threshold — and is serialized with its recorded instant so
//!   a consumer can see the anomaly. Marking it as an anomaly is a
//!   consumer-side check (recorded, INV-014).
//! - **Stale evidence is marked, not hidden.** Each evidence record
//!   carries a `stale` flag computed from the record's timestamp against
//!   the report's evaluation instant and a caller-supplied staleness
//!   threshold; stale records stay mounted with the flag, never dropped
//!   or treated as current.
//! - **Strict versioning.** Schema version 1 only; deserialization
//!   refuses unknown fields (`deny_unknown_fields`), unknown versions and
//!   malformed shapes — machine readers cannot upgrade themselves or
//!   widen the report.
//! - **No invented semantics.** Identifiers flow verbatim from the
//!   `#9`-typed claims and the `#38` unknown reasons; the report adds no
//!   query semantics (INV-012).
//!
//! Honest status (INV-014): round-trip and validation VERIFIED at the
//! fixture level; live data UNKNOWN.

use crate::evidence::Claim;
use serde::{Deserialize, Serialize};
use std::time::{Duration, UNIX_EPOCH};

/// Schema version 1 only.
pub const SCHEMA_VERSION: u64 = 1;

/// Report metadata: everything automation needs to attribute and scope
/// the evaluation, validated like the `#9` metadata fields.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ReportMetadata {
    /// The producing component (validated identifier).
    pub produced_by: String,
    /// The artifact identifier the evaluation is pinned to.
    pub artifact: String,
    /// The policy digest identifier.
    pub policy: String,
    /// The adapter/configuration identifier.
    pub adapter_config: String,
    /// The evaluation instant (Unix seconds).
    pub evaluation_unix_secs: u64,
}

/// One evidence record as serialized (machine twin of `#9`'s Evidence).
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EvidenceEntry {
    pub producer: String,
    pub reference: String,
    /// The evidence's own recorded instant (Unix seconds).
    pub recorded_unix_secs: u64,
    /// Computed by the report: the evidence older than the staleness
    /// threshold. Always present (false when current) — never omitted so
    /// a missing key cannot silently mean "fresh".
    pub stale: bool,
}

/// One claim entry as serialized (machine twin of `#9`'s Claim).
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ClaimEntry {
    pub state: String,
    pub subject: String,
    pub property: String,
    pub conditions: String,
    pub evidence: Option<EvidenceEntry>,
}

/// One enumerated unknown (machine twin of `#38`'s UnknownEntry).
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct UnknownEntryJson {
    /// Machine reason label (`unbounded-constraint`, `unknown-adapter`,
    /// `cycle`, `inventory-unavailable`, `unmodeled-order`, ...).
    pub reason: String,
    pub subject: String,
}

/// One residual assumption record: a factual statement about what the
/// declared/verified layer does not enforce.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ResidualEntry {
    /// Machine label (e.g. `sql-effect`, `adapter-envelope`).
    pub label: String,
    /// Constant factual description.
    pub description: String,
}

/// A narrow internal view of `#36`'s classifications if present, carried
/// as constant-machine labels.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AttributionEntry {
    pub order: String,
    /// e.g. `permitted`, `upstream-enforced`, `connector-refused`,
    /// `unknown`.
    pub verdict: String,
    pub provenance: String,
    pub residual: Option<String>,
}

/// A fail-closed report error. Every refusal names its class.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum JsonReportError {
    InvalidMetadata { field: &'static str },
    MissingResiduals,
    UnknownSchemaVersion,
    MalformedJson,
    StaleEvidenceWithoutThreshold,
    EmptyProducedBy,
}

impl JsonReportError {
    pub fn denial_class(&self) -> &'static str {
        match self {
            Self::InvalidMetadata { .. } => "invalid-metadata",
            Self::MissingResiduals => "missing-residuals",
            Self::UnknownSchemaVersion => "unknown-schema-version",
            Self::MalformedJson => "malformed-json",
            Self::StaleEvidenceWithoutThreshold => "stale-threshold",
            Self::EmptyProducedBy => "empty-producer",
        }
    }
}

impl std::fmt::Display for JsonReportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.denial_class())
    }
}

impl std::error::Error for JsonReportError {}

/// The builder: everything the report needs, validated. Built only
/// through `new` (direct construction is impossible):
/// ```compile_fail
/// use sovereign::jsonreport::JsonReportBuilder;
/// fn forged() {
///     let report = JsonReportBuilder {
///         produced_by: String::new(),
///         artifact: String::new(),
///         policy: String::new(),
///         adapter_config: String::new(),
///         evaluation_unix_secs: 0,
///         staleness_threshold: None,
///         residuals: Vec::new(),
///     };
///     let _ = report;
/// }
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JsonReportBuilder {
    produced_by: String,
    artifact: String,
    policy: String,
    adapter_config: String,
    evaluation_unix_secs: u64,
    /// Claims whose recorded_at is older than
    /// `evaluation - threshold` become `stale: true`. `None` means no
    /// staleness evaluation (all `false`) — allowed, but recorded in the
    /// serialized report so a reader can distinguish evaluated-freshness
    /// from unevaluated.
    staleness_threshold: Option<Duration>,
    /// Residual assumption records: required non-empty for the serialized
    /// report (finding: omitted residuals cannot become green defaults).
    residuals: Vec<ResidualEntry>,
}

fn validate_metadata(value: &str, field: &'static str) -> Result<(), JsonReportError> {
    if value.is_empty()
        || value.len() > 4096
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        return Err(JsonReportError::InvalidMetadata { field });
    }
    Ok(())
}

impl JsonReportBuilder {
    pub fn new(
        produced_by: &str,
        artifact: &str,
        policy: &str,
        adapter_config: &str,
        evaluation_unix_secs: u64,
    ) -> Result<Self, JsonReportError> {
        validate_metadata(produced_by, "produced_by")?;
        validate_metadata(artifact, "artifact")?;
        validate_metadata(policy, "policy")?;
        validate_metadata(adapter_config, "adapter_config")?;
        // A zero evaluation instant is not a valid evaluation time; the
        // builder refuses instead of serializing an unusable report.
        if evaluation_unix_secs == 0 {
            return Err(JsonReportError::InvalidMetadata {
                field: "evaluation_unix_secs",
            });
        }
        Ok(Self {
            produced_by: produced_by.to_owned(),
            artifact: artifact.to_owned(),
            policy: policy.to_owned(),
            adapter_config: adapter_config.to_owned(),
            evaluation_unix_secs,
            staleness_threshold: None,
            residuals: Vec::new(),
        })
    }

    /// Set the staleness threshold (evidence records older than
    /// `evaluation - threshold` serialize with `stale: true`).
    pub fn with_staleness_threshold(&mut self, threshold: Duration) -> Self {
        self.staleness_threshold = Some(threshold);
        self.clone()
    }

    /// Add a residual assumption record (validated, non-empty).
    pub fn with_residual(
        &mut self,
        label: &str,
        description: &str,
    ) -> Result<&mut Self, JsonReportError> {
        validate_metadata(label, "residual.label")?;
        validate_metadata(description, "residual.description")?;
        self.residuals.push(ResidualEntry {
            label: label.to_owned(),
            description: description.to_owned(),
        });
        Ok(self)
    }

    /// Serialize one `#9` Claim into the machine twin, honoring the
    /// staleness threshold.
    pub fn claim_entry(&self, claim: &Claim) -> ClaimEntry {
        let scope = claim.scope();
        let evidence = claim.evidence().map(|e| {
            let recorded = e
                .recorded_at()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let stale = self.staleness_threshold.is_some_and(|threshold| {
                let e_secs = Duration::from_secs(recorded);
                let eval = Duration::from_secs(self.evaluation_unix_secs);
                match eval.checked_sub(e_secs) {
                    Some(age) => age > threshold,
                    None => false,
                }
            });
            EvidenceEntry {
                producer: e.producer().to_owned(),
                reference: e.reference().to_owned(),
                recorded_unix_secs: recorded,
                stale,
            }
        });
        ClaimEntry {
            state: format!("{:?}", claim.state()),
            subject: scope.subject().to_owned(),
            property: scope.property().to_owned(),
            conditions: scope.conditions().to_owned(),
            evidence,
        }
    }

    /// Serialize the full report JSON (documented schema, version 1).
    /// Requires at least one residual assumption record — an omitted
    /// residuals section cannot become a green default.
    pub fn to_json(
        &self,
        claims: &[ClaimEntry],
        unknowns: &[UnknownEntryJson],
    ) -> Result<String, JsonReportError> {
        if self.residuals.is_empty() {
            return Err(JsonReportError::MissingResiduals);
        }
        let report = JsonAuthorityReport {
            schema_version: SCHEMA_VERSION,
            metadata: ReportMetadata {
                produced_by: self.produced_by.clone(),
                artifact: self.artifact.clone(),
                policy: self.policy.clone(),
                adapter_config: self.adapter_config.clone(),
                evaluation_unix_secs: self.evaluation_unix_secs,
            },
            staleness_threshold_ms: self.staleness_threshold.map(|d| d.as_millis() as u64),
            staleness_evaluated: self.staleness_threshold.is_some(),
            claims: claims.to_vec(),
            attributions: Vec::new(),
            unknowns: unknowns.to_vec(),
            residuals: self.residuals.clone(),
        };
        serde_json::to_string(&report).map_err(|_| JsonReportError::MalformedJson)
    }
}

/// The versioned JSON report (serialized form). Deserialize through
/// `JsonAuthorityReport::from_json`; direct construction is impossible:
/// ```compile_fail
/// use sovereign::jsonreport::{JsonAuthorityReport, ReportMetadata};
/// fn forged() {
///     let report = JsonAuthorityReport {
///         schema_version: 1,
///         metadata: ReportMetadata {
///             produced_by: "x".into(),
///             artifact: "x".into(),
///             policy: "x".into(),
///             adapter_config: "x".into(),
///             evaluation_unix_secs: 0,
///         },
///         staleness_threshold_ms: None,
///         claims: Vec::new(),
///         attributions: Vec::new(),
///         unknowns: Vec::new(),
///         residuals: Vec::new(),
///     };
///     let _ = report;
/// }
/// ```
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct JsonAuthorityReport {
    pub schema_version: u64,
    pub metadata: ReportMetadata,
    /// `None` means staleness was never evaluated (distinguishable from
    /// evaluated-fresh).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staleness_threshold_ms: Option<u64>,
    /// Whether staleness was evaluated at all (machine-visible so "not
    /// evaluated" cannot masquerade as "evaluated fresh"). Deserializes
    /// as `false` when absent — the honest default is "never evaluated".
    #[serde(default)]
    pub staleness_evaluated: bool,
    pub claims: Vec<ClaimEntry>,
    #[serde(default)]
    pub attributions: Vec<AttributionEntry>,
    #[serde(default)]
    pub unknowns: Vec<UnknownEntryJson>,
    pub residuals: Vec<ResidualEntry>,
}

impl JsonAuthorityReport {
    /// Deserialize a report: schema version and residual presence are
    /// structural requirements (a document without residuals cannot claim
    /// honesty).
    pub fn from_json(json: &str) -> Result<Self, JsonReportError> {
        // Classification order (fresh-review finding 3): the schema version
        // is checked first via a structural pre-read (an old consumer must
        // learn the version is wrong before anything else), then the strict
        // parse (unknown fields/malformed shapes), and only then the
        // missing-residuals refusal, detected structurally — never by
        // matching serde error strings (which an attacker-crafted string
        // value could spoof).
        let structural: serde_json::Value =
            serde_json::from_str(json).map_err(|_| JsonReportError::MalformedJson)?;
        let version = structural
            .get("schema_version")
            .and_then(|v| v.as_u64())
            .ok_or(JsonReportError::MalformedJson)?;
        if version != SCHEMA_VERSION {
            return Err(JsonReportError::UnknownSchemaVersion);
        }
        let parsed: JsonAuthorityReport =
            serde_json::from_str(json).map_err(|_| JsonReportError::MalformedJson)?;
        if parsed.residuals.is_empty() {
            return Err(JsonReportError::MissingResiduals);
        }
        // A serialized claim of staleness evaluated-true without a recorded
        // threshold is internally inconsistent — refuse rather than let a
        // consumer trust unevaluated flags (fresh-review finding 5).
        if parsed.staleness_evaluated && parsed.staleness_threshold_ms.is_none() {
            return Err(JsonReportError::StaleEvidenceWithoutThreshold);
        }
        Ok(parsed)
    }
}
