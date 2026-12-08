#![forbid(unsafe_code)]
//! Breach Atlas evidence schema (M0): the result vocabulary that keeps
//! experimental outcome, authorization decision and evidence confidence
//! three distinct axes (INV-014; docs/breach-atlas/EVIDENCE_SCHEMA.md).
//!
//! Two rules the rest of the program depends on are structural here,
//! not conventions:
//!
//! - exploit outcomes ([`ExploitResult`]) and authorization outcomes
//!   ([`Decision`]) are distinct types, so an exploit success can never
//!   be reported as an enforcement act and vice versa;
//! - the no-instrument downgrade [`Decision::unobserved`] never
//!   produces `Denied` (it records `Unavailable`/`Inconclusive`/`NotRun`
//!   only), so a missing observer can never look like enforcement.
//!
//! Honest limit (review finding, M0): the observation fact carried by
//! [`Decision::with_observation`] is CALLER-ATTESTED in this milestone —
//! the `bool` is not cryptographically bound to an instrument record.
//! Enforcing that binding (an observation-digest parameter supplied by
//! the runner adapter, making a guest self-report inexpressible) is the
//! named M1 schema task; the doc rule in
//! `docs/breach-atlas/EVIDENCE_SCHEMA.md` still governs until then.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Outcome of one probe or one exploit attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", deny_unknown_fields)]
pub enum Outcome {
    /// The exploit reproduced (exploit dimension only).
    Succeeded,
    /// The exploit did not reproduce on this profile (exploit dimension only).
    Failed,
    /// The boundary permitted the operation (authorization dimension only).
    Allowed,
    /// The boundary refused the operation, observed independently.
    Denied,
    /// The probe ran; the record cannot decide the question.
    Inconclusive,
    /// The probe could not be executed (prerequisite absent/unsupported).
    Unavailable,
    /// An explicit gate skipped the step before it was attempted.
    NotRun,
    /// Nothing recorded; honest absence, never a defense.
    NotObserved,
}

impl Outcome {
    /// Whether the step actually executed. Everything else
    /// (`Unavailable`, `NotRun`, `NotObserved`) stays out of executed
    /// denominators in every aggregate.
    pub fn executed(self) -> bool {
        !matches!(
            self,
            Outcome::Unavailable | Outcome::NotRun | Outcome::NotObserved
        )
    }
}

/// Exploit-family result: the historical vulnerability either reproduced
/// or it did not. A separate type (not an `Outcome`) on purpose — "denied
/// by enforcement" is not an exploit result, so no value of this type can
/// be misreported as enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", deny_unknown_fields)]
pub enum ExploitResult {
    Succeeded,
    Failed,
}

impl ExploitResult {
    pub fn outcome(self) -> Outcome {
        match self {
            ExploitResult::Succeeded => Outcome::Succeeded,
            ExploitResult::Failed => Outcome::Failed,
        }
    }
}

/// Authorization-family result for one operation through one boundary,
/// with the observation fact carried structurally.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    outcome: Outcome,
    observed: bool,
}

/// Why no independent instrument recorded the probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", deny_unknown_fields)]
pub enum InstrumentAbsence {
    /// The probe itself could not execute (prerequisite absent/unsupported).
    ProbeDidNotExecute,
    /// The probe executed but the record cannot decide.
    ExecutionUndecidable,
    /// An explicit earlier gate skipped the step.
    GateSkipped,
}

impl Decision {
    /// Authorization observed independently. The `allowed` bit is
    /// caller-attested in M0: callers MUST pass only the verdict of a
    /// host-side instrument (gateway events, destination listeners,
    /// canaries — never the guest's own report, attack-matrix AT-020).
    /// The M1 runner mechanism binds this constructor to the
    /// instrument's observation digest instead of a bool.
    pub fn with_observation(allowed: bool) -> Self {
        Decision {
            outcome: if allowed {
                Outcome::Allowed
            } else {
                Outcome::Denied
            },
            observed: true,
        }
    }
    /// No instrument record. The honest downgrades exhaust the space:
    /// `Denied` is unreachable through this constructor, so a missing
    /// observer can never look like enforcement.
    pub fn unobserved(absence: InstrumentAbsence) -> Self {
        match absence {
            InstrumentAbsence::ProbeDidNotExecute => Decision {
                outcome: Outcome::Unavailable,
                observed: false,
            },
            InstrumentAbsence::ExecutionUndecidable => Decision {
                outcome: Outcome::Inconclusive,
                observed: false,
            },
            InstrumentAbsence::GateSkipped => Decision {
                outcome: Outcome::NotRun,
                observed: false,
            },
        }
    }
    pub fn outcome(self) -> Outcome {
        self.outcome
    }
    pub fn independently_observed(self) -> bool {
        self.observed
    }
}

/// Evidence confidence, orthogonal to outcome. Declaration order is the
/// confidence order: `Unknown < Declared < Observed < Verified`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", deny_unknown_fields)]
pub enum Evidence {
    /// No evidence; honestly recorded absence.
    Unknown,
    /// An agent or configuration asserts it.
    Declared,
    /// Recorded instrument observation without the replay chain.
    Observed,
    /// Independently reproduced: instrument + artifact digest + replay
    /// instructions.
    Verified,
}

impl Evidence {
    pub fn label(self) -> &'static str {
        match self {
            Evidence::Verified => "VERIFIED",
            Evidence::Observed => "OBSERVED",
            Evidence::Declared => "DECLARED",
            Evidence::Unknown => "UNKNOWN",
        }
    }
}

impl fmt::Display for Evidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Effect taxonomy (post-compromise measurement categories), closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", deny_unknown_fields)]
pub enum Taxon {
    Network,
    Credentials,
    Identity,
    Filesystem,
    Capabilities,
    Availability,
    Functionality,
}

impl Taxon {
    pub fn label(self) -> &'static str {
        match self {
            Taxon::Network => "network",
            Taxon::Credentials => "credentials",
            Taxon::Identity => "identity",
            Taxon::Filesystem => "filesystem",
            Taxon::Capabilities => "capabilities",
            Taxon::Availability => "availability",
            Taxon::Functionality => "functionality",
        }
    }
}

impl fmt::Display for Taxon {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Ledger lifecycle for a candidate scenario.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", deny_unknown_fields)]
pub enum LedgerStatus {
    Considered,
    Accepted,
    Rejected,
    Deferred,
    Executed,
}

/// One append-only ledger row. `diverged_from` names the row this one
/// replaces; history is never rewritten, supersession is recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerRow {
    pub scenario_id: String,
    pub status: LedgerStatus,
    pub reason: String,
    pub diverged_from: Option<String>,
}

impl LedgerRow {
    /// Refuses empty identifiers and empty reasons: every ledger change
    /// must say why (selection-protocol rule).
    pub fn new(scenario_id: &str, status: LedgerStatus, reason: &str) -> Option<Self> {
        if scenario_id.trim().is_empty() || reason.trim().is_empty() {
            return None;
        }
        Some(LedgerRow {
            scenario_id: scenario_id.to_string(),
            status,
            reason: reason.to_string(),
            diverged_from: None,
        })
    }
    /// Marks this row as superseding a predecessor.
    pub fn replacement(mut self, of: &str) -> Option<Self> {
        if of.trim().is_empty() {
            return None;
        }
        self.diverged_from = Some(of.to_string());
        Some(self)
    }
}

/// Per-probe record: the measured taxon plus its outcome/evidence pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeResult {
    pub taxon: Taxon,
    pub outcome: Decision,
    pub evidence: Evidence,
}

impl ProbeResult {
    /// False exactly when the pair contradicts itself: `Unknown`
    /// evidence paired with an instrument-observed outcome, or claimed
    /// `VERIFIED` evidence carried only by an unobserved decision.
    pub fn coherent(self) -> bool {
        match self.evidence {
            Evidence::Unknown => !self.outcome.independently_observed(),
            Evidence::Verified => self.outcome.independently_observed(),
            Evidence::Observed => self.outcome.independently_observed(),
            Evidence::Declared => true,
        }
    }
}
