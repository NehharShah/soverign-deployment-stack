//! Scoped assertions and evidence metadata, not an evidence verifier.
//!
//! A caller can fabricate every field. Successful construction only validates
//! structure: it does not check referenced bytes, signatures, freshness, producer
//! identity, assumptions, proof validity or whether a mechanism is active. These
//! records must never grant authority or serve as production admission results.
//! Reports can retain several claims about one subject with distinct states,
//! scopes and evidence; no aggregate assurance status is defined.

use std::{error::Error, fmt, time::SystemTime};

const MAX_METADATA_BYTES: usize = 4096;

/// Orthogonal descriptions from INV-014, not scores or an assurance ladder.
///
/// UNKNOWN is the conservative default; it neither asserts a failure nor
/// establishes a successful check. No state automatically implies another.
///
/// States cannot be ordered:
/// ```compile_fail
/// use sovereign::evidence::ClaimState;
/// let stronger = ClaimState::Proven > ClaimState::Verified;
/// ```
///
/// States cannot be converted into a security boolean:
/// ```compile_fail
/// use sovereign::evidence::ClaimState;
/// let secure: bool = ClaimState::Verified.into();
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ClaimState {
    /// A named property is asserted to have a proof under stated assumptions.
    Proven,
    /// A specified check is asserted to have passed within its recorded scope.
    Verified,
    /// A named mechanism is asserted to actively apply the rule.
    Enforced,
    /// Behavior is asserted to have been seen in a bounded run or trace.
    Observed,
    /// Desired authority is stated without asserting implementation.
    Declared,
    /// Enforcement is asserted to be weaker than the requested declaration.
    Degraded,
    /// Evidence is missing, stale, insufficient or cannot support a comparison.
    #[default]
    Unknown,
    /// The necessary mechanism or property is absent for the relevant adapter.
    Unsupported,
    /// A check or invariant is asserted to have been violated.
    Failed,
}

/// A structural validation error. Input values are never included in errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValidationError {
    InvalidMetadata { field: &'static str },
    MissingEvidence { state: ClaimState },
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMetadata { field } => write!(
                f,
                "{field} must be 1..=4096 UTF-8 bytes, without control characters \
                 or leading/trailing whitespace"
            ),
            Self::MissingEvidence { state } => {
                write!(
                    f,
                    "{state:?} requires evidence with a producer and reference"
                )
            }
        }
    }
}

impl Error for ValidationError {}

fn metadata(value: &str, field: &'static str) -> Result<String, ValidationError> {
    if value.is_empty()
        || value.len() > MAX_METADATA_BYTES
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        return Err(ValidationError::InvalidMetadata { field });
    }
    Ok(value.to_owned())
}

/// The subject, named property and conditions to which a claim is limited.
///
/// `subject` identifies the relevant workload, artifact, configuration, component
/// or model. `conditions` describes assumptions, runtime/adapter/tool versions,
/// artifact/policy bindings and test/model bounds as applicable. Detailed context
/// belongs in the referenced report. These fields are exact human-readable
/// descriptions, not authenticated identities or a machine-checked scope schema.
/// A caller must establish completeness and applicability before using a claim.
///
/// Each field is 1..=4096 UTF-8 bytes, without control characters or edge
/// whitespace. Text is not trimmed, normalized, case-folded or interpreted.
/// All three fields participate in equality. No claim may omit its scope.
///
/// Private fields prevent unchecked construction:
/// ```compile_fail
/// use sovereign::evidence::ClaimScope;
/// let scope = ClaimScope {
///     subject: "".into(), property: "".into(), conditions: "".into(),
/// };
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ClaimScope {
    subject: String,
    property: String,
    conditions: String,
}

impl ClaimScope {
    pub fn new(
        subject: impl AsRef<str>,
        property: impl AsRef<str>,
        conditions: impl AsRef<str>,
    ) -> Result<Self, ValidationError> {
        Ok(Self {
            subject: metadata(subject.as_ref(), "scope.subject")?,
            property: metadata(property.as_ref(), "scope.property")?,
            conditions: metadata(conditions.as_ref(), "scope.conditions")?,
        })
    }

    pub fn subject(&self) -> &str {
        &self.subject
    }

    pub fn property(&self) -> &str {
        &self.property
    }

    pub fn conditions(&self) -> &str {
        &self.conditions
    }
}

/// Caller-supplied provenance for a referenced evidence record.
///
/// The producer names the tool/component/reviewer and applicable version. The
/// reference is an opaque identifier or locator: it is never fetched, decoded or
/// treated as an approved path/URL. Both fields follow ClaimScope's text limits.
/// `recorded_at` is the caller's timestamp; it does not establish freshness or a
/// trusted clock. Scope conditions must describe the relevant observation window
/// or model bounds separately. All fields participate in equality.
///
/// No secret bytes should be stored in metadata. Debug output is for development,
/// not a redacted audit format. Future renderers must escape untrusted text for
/// their output context; this validation is not HTML/terminal sanitization.
///
/// Private fields prevent bypassing producer/reference validation:
/// ```compile_fail
/// use sovereign::evidence::Evidence;
/// use std::time::SystemTime;
/// let evidence = Evidence {
///     producer: "".into(), reference: "".into(), recorded_at: SystemTime::UNIX_EPOCH,
/// };
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Evidence {
    producer: String,
    reference: String,
    recorded_at: SystemTime,
}

impl Evidence {
    pub fn new(
        producer: impl AsRef<str>,
        reference: impl AsRef<str>,
        recorded_at: SystemTime,
    ) -> Result<Self, ValidationError> {
        Ok(Self {
            producer: metadata(producer.as_ref(), "evidence.producer")?,
            reference: metadata(reference.as_ref(), "evidence.reference")?,
            recorded_at,
        })
    }

    pub fn producer(&self) -> &str {
        &self.producer
    }

    pub fn reference(&self) -> &str {
        &self.reference
    }

    pub fn recorded_at(&self) -> SystemTime {
        self.recorded_at
    }
}

/// One scoped assertion, optionally accompanied by evidence metadata.
///
/// VERIFIED and PROVEN require a producer, reference and timestamp through a
/// validated Evidence value. Other states may lack evidence or retain evidence
/// without being promoted. For example, UNKNOWN can retain an obsolete report.
/// State-specific semantic requirements in SECURITY_INVARIANTS.md still apply:
/// construction does not establish that an ENFORCED mechanism is active or that
/// a FAILED claim has a reproducible counterexample. There is no admission API.
///
/// Claims require a scope at the type boundary:
/// ```compile_fail
/// use sovereign::evidence::{Claim, ClaimState};
/// let claim = Claim::new(ClaimState::Verified, None, None);
/// ```
///
/// Private fields prevent bypassing the constructor:
/// ```compile_fail
/// use sovereign::evidence::{Claim, ClaimScope, ClaimState};
/// let scope = ClaimScope::new("subject", "property", "conditions").unwrap();
/// let claim = Claim { state: ClaimState::Proven, scope, evidence: None };
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Claim {
    state: ClaimState,
    scope: ClaimScope,
    evidence: Option<Evidence>,
}

impl Claim {
    pub fn new(
        state: ClaimState,
        scope: ClaimScope,
        evidence: Option<Evidence>,
    ) -> Result<Self, ValidationError> {
        if matches!(state, ClaimState::Verified | ClaimState::Proven) && evidence.is_none() {
            return Err(ValidationError::MissingEvidence { state });
        }
        Ok(Self {
            state,
            scope,
            evidence,
        })
    }

    pub fn state(&self) -> ClaimState {
        self.state
    }

    pub fn scope(&self) -> &ClaimScope {
        &self.scope
    }

    pub fn evidence(&self) -> Option<&Evidence> {
        self.evidence.as_ref()
    }
}
