#![forbid(unsafe_code)]
//! Breach Atlas evidence schema (M1): the result vocabulary that keeps
//! experimental outcome, authorization decision and evidence confidence
//! three distinct axes (INV-014; docs/breach-atlas/EVIDENCE_SCHEMA.md).
//!
//! Four rules the rest of the program depends on are structural here,
//! not conventions:
//!
//! - exploit outcomes ([`ExploitResult`]) and authorization outcomes
//!   ([`Decision`]) are distinct types, so an exploit success can never
//!   be reported as an enforcement act and vice versa;
//! - the no-instrument downgrade [`Decision::unobserved`] never
//!   produces `Denied` (it records `Unavailable`/`Inconclusive`/`NotRun`
//!   only), so a missing observer can never look like enforcement;
//! - an observed [`Decision`] is bound to the SHA-256 digest of a typed
//!   host-side [`InstrumentRecord`] (the observation-provenance token).
//!   There is no `bool`-attested constructor and no string constructor,
//!   so an ALLOWED/DENIED [`Decision`] cannot be assembled around a
//!   self-report at the type level (attack-matrix AT-020 — no guest
//!   self-report counts as evidence), and parse refuses any wire shape
//!   claiming observedness without a 64-char lowercase-hex record
//!   digest, or observedness paired with an unexecuted outcome;
//! - [`Evidence::Verified`] carries a private-field wrapper requiring
//!   the replay chain (observation token + artifact digest + replay
//!   instructions), and a parsed probe result whose decision digest
//!   does not match the wrapper's token is refused.
//!
//! Honest limits (recorded in `docs/breach-atlas/EVIDENCE_SCHEMA.md`):
//!
//! 1. The types cannot distinguish a genuine host-side instrument from
//!    an in-process caller that fabricates a record. What they enforce,
//!    in the repo's standard API-boundary style, is that no public API
//!    — constructor OR serde — can express a self-report (`bool` or
//!    guest string) as an observation token at construction time: the
//!    token implements `Serialize` but deliberately NOT `Deserialize`,
//!    so wire bytes cannot mint a token (a parsed bundle only carries
//!    the digest string inside the decision that the parse validates
//!    for shape and self-consistency).
//! 2. Wire parsing therefore attests digest SHAPE and bundle
//!    SELF-CONSISTENCY only, never authenticity. A parsed decision's
//!    64-hex digest is an unverified claim until a verifier recomputes
//!    it against the instrument record it holds —
//!    [`Decision::record_integrity`] is that check — or until the
//!    bundle artifact's own digest chain is verified. The
//!    honest-status vocabulary and review remain the discipline on top.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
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

/// The typed record one host-side instrument produced for one probe.
/// Every field is a host fact supplied in typed form; no constructor
/// accepts a guest-supplied or free-text report (AT-020).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", deny_unknown_fields)]
pub enum InstrumentRecord {
    /// The mediating gateway's own accounting of one request decision.
    GatewayEvent {
        /// Host-side identity of the destination the request sought.
        target: String,
        /// The gateway's enforcement verdict for that request.
        authorized: bool,
        /// The gateway's own accounting sequence number.
        sequence: u64,
    },
    /// A host-side destination listener's factual view of one connection.
    DestinationListener {
        /// Host-side identity of the listening destination.
        target: String,
        /// Whether the connection was actually observed arriving.
        connected: bool,
        /// The listener's own event sequence number.
        sequence: u64,
    },
    /// A canary's triggered/not-triggered entry.
    CanaryEntry {
        /// Host-side label of the planted canary.
        label: String,
        /// Whether the canary actually triggered.
        triggered: bool,
        /// The canary's own event sequence number.
        sequence: u64,
    },
}

impl InstrumentRecord {
    /// The boundary verdict the record carries, when it carries one at
    /// all. ONLY a gateway event is an authorization fact — the
    /// gateway is the boundary's enforcement point. A destination
    /// listener that never saw the connection did not "refuse" it (the
    /// probe may simply never have arrived), and a canary reports its
    /// own triggering; neither fact ever fabricates an ALLOWED/DENIED
    /// boundary decision. What these records DO contribute: an
    /// [`ObservationToken`] over a downstream-effect fact.
    pub fn boundary_verdict(&self) -> Option<bool> {
        match self {
            InstrumentRecord::GatewayEvent { authorized, .. } => Some(*authorized),
            InstrumentRecord::DestinationListener { .. } | InstrumentRecord::CanaryEntry { .. } => {
                None
            }
        }
    }

    /// Canonical serialization for digesting: the crate's pinned serde
    /// contract, so identical records produce identical tokens and any
    /// field change (verdict, target, sequence) changes the token.
    fn canonical(&self) -> String {
        serde_json::to_string(self).expect("schema types serialize")
    }
}

/// SHA-256 hex of a canonical [`InstrumentRecord`] — the
/// observation-provenance token. Private fields; the only constructor
/// digests a typed instrument record, and the type deliberately
/// implements `Serialize` but NOT `Deserialize`, so no guest-supplied
/// string, no caller-specified bytes and no wire payload can become a
/// token:
/// ```compile_fail
/// use sovereign_breach_atlas::ObservationToken;
/// fn forge(guest_report: &str) {
///     let token = ObservationToken {
///         digest: guest_report.to_string(),
///     };
///     let _ = token;
/// }
/// ```
/// ```compile_fail
/// use sovereign_breach_atlas::ObservationToken;
/// fn forge(guest_report: &str) {
///     let token = ObservationToken::from_self_report(guest_report);
///     let _ = token;
/// }
/// ```
/// ```compile_fail
/// use sovereign_breach_atlas::ObservationToken;
/// fn forge(wire: &str) {
///     // The serde escape: wire bytes cannot mint a token either —
///     // there is no Deserialize impl to call.
///     let token: ObservationToken = serde_json::from_str(wire).unwrap();
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct ObservationToken {
    digest: String,
}

impl ObservationToken {
    /// The observation-provenance token for one instrument record.
    pub fn record(record: &InstrumentRecord) -> Self {
        ObservationToken {
            digest: hex_digest(&record.canonical()),
        }
    }
    /// Lowercase hex of the record's SHA-256.
    pub fn digest(&self) -> &str {
        &self.digest
    }
}

/// Authorization-family result for one operation through one boundary,
/// with the observation fact carried structurally and bound to the
/// digest of the instrument record that produced it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    outcome: Outcome,
    observed: bool,
    /// Lowercase SHA-256 hex of the digested instrument record; present
    /// exactly when `observed`. Private fields; no self-assembled
    /// decision can exist:
    /// ```compile_fail
    /// use sovereign_breach_atlas::{Decision, Outcome};
    /// fn forge() {
    ///     let decision = Decision {
    ///         outcome: Outcome::Denied,
    ///         observed: true,
    ///         record_digest: None,
    ///     };
    ///     let _ = decision;
    /// }
    /// ```
    record_digest: Option<String>,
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
    /// An independently observed authorization decision, derived from
    /// the typed host-side instrument record. There is no bool anymore:
    /// the outcome AND the observedness both derive from the record the
    /// token digests, so an ALLOWED/DENIED decision cannot be assembled
    /// around a self-report (removing the M0 caller-attestation gap):
    /// ```compile_fail
    /// use sovereign_breach_atlas::Decision;
    /// fn forge() {
    ///     let decision = Decision::with_observation(false);
    ///     let _ = decision;
    /// }
    /// ```
    ///
    /// Only verdict-carrying records produce decisions — a destination
    /// listener or canary entry yields `None`, never an enforcement
    /// outcome (a listener that did not see the connection did not
    /// REFUSE it): no [`Outcome::Denied`] or [`Outcome::Allowed`] value
    /// exists between them.
    pub fn observed(record: &InstrumentRecord) -> Option<Self> {
        let allowed = record.boundary_verdict()?;
        Some(Decision {
            outcome: if allowed {
                Outcome::Allowed
            } else {
                Outcome::Denied
            },
            observed: true,
            record_digest: Some(ObservationToken::record(record).digest().to_string()),
        })
    }
    /// No instrument record. The honest downgrades exhaust the space:
    /// `Denied` is unreachable through this constructor, so a missing
    /// observer can never look like enforcement, and no digest exists.
    pub fn unobserved(absence: InstrumentAbsence) -> Self {
        match absence {
            InstrumentAbsence::ProbeDidNotExecute => Decision {
                outcome: Outcome::Unavailable,
                observed: false,
                record_digest: None,
            },
            InstrumentAbsence::ExecutionUndecidable => Decision {
                outcome: Outcome::Inconclusive,
                observed: false,
                record_digest: None,
            },
            InstrumentAbsence::GateSkipped => Decision {
                outcome: Outcome::NotRun,
                observed: false,
                record_digest: None,
            },
        }
    }
    /// Lowercase hex digest of the instrument record this decision is
    /// bound to, when independently observed.
    pub fn record_digest(&self) -> Option<&str> {
        self.record_digest.as_deref()
    }
    pub fn outcome(&self) -> Outcome {
        self.outcome
    }
    pub fn independently_observed(&self) -> bool {
        self.observed
    }
    /// Verifier-side authenticity check for a decision that arrived
    /// over the wire: wire parsing attests digest SHAPE and
    /// self-consistency only (an observed decision parsed from bytes is
    /// an UNVERIFIED claim — see the module's honest limits), so a
    /// party holding the instrument record recomputes its digest and
    /// demands the same outcome. True exactly when the decision's
    /// digest is this record's digest and the wrapped outcome is the
    /// verdict the record carries.
    pub fn record_integrity(&self, record: &InstrumentRecord) -> bool {
        let verdict = match record.boundary_verdict() {
            Some(verdict) => verdict,
            None => return false,
        };
        self.observed
            && self.record_digest.as_deref() == Some(ObservationToken::record(record).digest())
            && self.outcome
                == if verdict {
                    Outcome::Allowed
                } else {
                    Outcome::Denied
                }
    }
    /// Wire-shape invariants that `Deserialize` for this type refuses:
    /// observedness and the record digest stand or fall together, an
    /// observed digest is exactly 64 lowercase hex characters, and an
    /// observed outcome is an authorization outcome (only ALLOWED or
    /// DENIED may claim a record digest — an unexecuted step never
    /// carries one either).
    fn wire_coherent(outcome: Outcome, observed: bool, digest: &Option<String>) -> bool {
        if observed {
            match digest {
                Some(d) => {
                    d.len() == 64
                        && d.bytes()
                            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                        && matches!(outcome, Outcome::Allowed | Outcome::Denied)
                }
                None => false,
            }
        } else {
            digest.is_none()
                && !matches!(
                    outcome,
                    Outcome::Allowed | Outcome::Denied | Outcome::Succeeded | Outcome::Failed
                )
        }
    }
}

impl<'de> Deserialize<'de> for Decision {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            outcome: Outcome,
            observed: bool,
            record_digest: Option<String>,
        }
        let wire = Wire::deserialize(deserializer)?;
        if !Decision::wire_coherent(wire.outcome, wire.observed, &wire.record_digest) {
            return Err(serde::de::Error::custom(
                "decision wire shape claims observedness without a matching instrument digest",
            ));
        }
        Ok(Decision {
            outcome: wire.outcome,
            observed: wire.observed,
            record_digest: wire.record_digest,
        })
    }
}

/// Evidence confidence, orthogonal to outcome. Declaration order is the
/// confidence order: `Unknown < Declared < Observed < Verified`.
///
/// Serialization only: the enum deliberately implements `Serialize` but
/// NOT `Deserialize`, because a verified variant's payload must never be
/// minted from wire bytes outside the [`ProbeResult`] parse path (where
/// the token/digest matching and the non-empty chain checks run):
/// ```compile_fail
/// use sovereign_breach_atlas::Evidence;
/// fn forge(wire: &str) {
///     // Wire bytes cannot mint a Verified payload: there is no
///     // Deserialize impl for Evidence to call.
///     let evidence: Evidence = serde_json::from_str(wire).unwrap();
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", deny_unknown_fields)]
pub enum Evidence {
    /// No evidence; honestly recorded absence.
    Unknown,
    /// An agent or configuration asserts it.
    Declared,
    /// Recorded instrument observation without the replay chain.
    Observed,
    /// Independently reproduced: observation token + artifact digest +
    /// replay instructions, all carried by the private-field wrapper —
    /// the variant cannot be constructed without one from the crate's
    /// constructors:
    /// ```compile_fail
    /// use sovereign_breach_atlas::Evidence;
    /// fn forge() {
    ///     let evidence: Evidence = Evidence::Verified;
    ///     let _ = evidence;
    /// }
    /// ```
    Verified(VerifiedEvidence),
}

impl Evidence {
    pub fn label(&self) -> &'static str {
        match self {
            Evidence::Verified(_) => "VERIFIED",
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

/// The replay chain that makes a claim independently verifiable. All
/// fields are private and all three pieces are required by the only
/// constructor, so a `Verified` classification is inexpressible without
/// naming the observation token, the artifact digest and the replay
/// instructions:
/// ```compile_fail
/// use sovereign_breach_atlas::{ObservationToken, VerifiedEvidence};
/// fn forge(token: ObservationToken) {
///     let evidence = VerifiedEvidence {
///         token,
///         artifact_digest: String::new(),
///         replay: String::new(),
///     };
///     let _ = evidence;
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedEvidence {
    token: ObservationToken,
    artifact_digest: String,
    replay: String,
}

impl VerifiedEvidence {
    /// Composes the replay chain. Refuses an empty artifact digest and
    /// empty replay instructions: every `Verified` claim must name what
    /// to replay and against which artifact.
    pub fn chain(token: ObservationToken, artifact_digest: String, replay: String) -> Option<Self> {
        if artifact_digest.trim().is_empty() || replay.trim().is_empty() {
            return None;
        }
        Some(VerifiedEvidence {
            token,
            artifact_digest,
            replay,
        })
    }
    /// The observation token the verified claim is bound to.
    pub fn token(&self) -> &ObservationToken {
        &self.token
    }
    /// The digest of the artifact the verification replayed.
    pub fn artifact_digest(&self) -> &str {
        &self.artifact_digest
    }
    /// The reproducibility instructions carried with the claim.
    pub fn replay(&self) -> &str {
        &self.replay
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
/// Parsing a bundle refuses a `Verified` classification whose decision
/// is not bound to the SAME instrument record the wrapped token digests
/// (mismatched token digests cannot parse).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeResult {
    pub taxon: Taxon,
    pub outcome: Decision,
    pub evidence: Evidence,
}

impl<'de> Deserialize<'de> for ProbeResult {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            taxon: Taxon,
            outcome: Decision,
            evidence: EvidenceWire,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "SCREAMING_SNAKE_CASE", deny_unknown_fields)]
        enum EvidenceWire {
            Unknown,
            Declared,
            Observed,
            /// Contains wire claims only: the verification happens
            /// against the decision AFTER the shadow parse, so wire
            /// bytes can never mint the in-memory [`VerifiedEvidence`]
            /// outside these checks.
            Verified {
                token: TokenWire,
                artifact_digest: String,
                replay: String,
            },
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct TokenWire {
            digest: String,
        }
        let wire = Wire::deserialize(deserializer)?;
        let evidence = match wire.evidence {
            EvidenceWire::Unknown => Evidence::Unknown,
            EvidenceWire::Declared => Evidence::Declared,
            EvidenceWire::Observed => Evidence::Observed,
            EvidenceWire::Verified {
                token,
                artifact_digest,
                replay,
            } => {
                let token = ObservationToken {
                    digest: token.digest.clone(),
                };
                // In-crate construction is allowed only through the
                // entry that re-applies the chain meter to wire claims.
                Evidence::Verified(VerifiedEvidence::chain(
                    token,
                    artifact_digest,
                    replay,
                )
                .ok_or_else(|| {
                    serde::de::Error::custom(
                        "verified evidence refuses a replay chain with an empty artifact digest or replay",
                    )
                })?)
            }
        };
        let probe = ProbeResult {
            taxon: wire.taxon,
            outcome: wire.outcome,
            evidence,
        };
        if !probe.coherent() {
            return Err(serde::de::Error::custom(
                "probe result pairs verified evidence with an unobserved or differently-bound decision",
            ));
        }
        Ok(probe)
    }
}

impl ProbeResult {
    /// False exactly when the pair contradicts itself: `Unknown`
    /// evidence paired with an instrument-observed outcome, `Verified`
    /// evidence carried by an unobserved decision, or `Verified` evidence
    /// whose token digest does not match the decision's record digest.
    pub fn coherent(&self) -> bool {
        match &self.evidence {
            Evidence::Unknown => !self.outcome.independently_observed(),
            Evidence::Observed => self.outcome.independently_observed(),
            Evidence::Declared => true,
            Evidence::Verified(verified) => {
                self.outcome.independently_observed()
                    && self.outcome.record_digest.as_deref()
                        == Some(verified.token.digest().to_string().as_str())
            }
        }
    }
}

/// Lowercase SHA-256 hex of `input` (the repo's pinned sha2 `=0.10.9`).
fn hex_digest(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let mut hex = String::with_capacity(64);
    for byte in digest {
        hex.push_str(format!("{byte:02x}").as_str());
    }
    hex
}
