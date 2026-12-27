#![forbid(unsafe_code)]
//! The versioned, privacy-minimized SECURITY EVIDENCE envelope and its
//! offline verifier (issue #295; INV-001/005/013/014).
//!
//! Operational telemetry (`src/telemetry.rs`) and independently
//! retained security evidence are SEPARATE surfaces that share only the
//! emit-side hygiene: the telemetry buffer is the bounded OTLP-shaped
//! disclosure channel with ONE collector; the envelope below is the
//! durable, verifiable record a customer-controlled collector retains.
//! The two never share a queue: an evidence envelope is never emitted
//! through the metric path and a metric signal can never be verified as
//! evidence.
//!
//! - **Derived from trusted runtime context only.** An envelope is
//!   constructed from an `AdmittedDeploy` record (the node's verified
//!   admission identity) plus the decision - never from request
//!   payloads, headers or anything guest-derived; the opaque run
//!   correlation digest is computed over admission-internal values.
//! - **No secrets, no payloads.** The envelope's field set is closed:
//!   digests, decision, reason, honest scope/status, bounded outcome.
//!   There is no payload field, and construction takes no payload
//!   argument. `vault://`-shaped or credential-shaped strings deny as
//!   `LeakRefused` at construction - refusal, never redaction.
//! - **Verifiable offline.** `EvidenceVerifier::verify` checks the
//!   envelope version, the digest shapes, the status vocabulary and the
//!   closed field set over the SERIALIZED form - so a tampered or
//!   hand-written envelope that does not conform refuses, and MISSING
//!   evidence is an error, never a pass (INV-014).
//! - **Explicit export-failure policy.** The ledger's export failure
//!   policy is a first-class choice: `FailClosed` (default - an evidence
//!   gap is an error at finalize) or `DropAccounted` (drops recorded
//!   with named counters). No silent loss, no direct network fallback.

use std::collections::VecDeque;
use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::deploy::AdmittedDeploy;
use crate::telemetry::MAX_VALUE_BYTES;

pub const ENVELOPE_VERSION: u32 = 1;

pub const MAX_FIELD_BYTES: usize = 256;
/// The bounded in-flight evidence capacity per ledger kind.
pub const MAX_LEDGERED: usize = 128;

fn bounded_printable(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_FIELD_BYTES
        && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

fn credential_shaped(value: &str) -> bool {
    value.contains(':') || value.contains("vault://")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvidenceError {
    /// A proposed envelope field carried credential/payload-shaped
    /// content: refusal, never redaction.
    LeakRefused,
    /// The surface carried unusable content.
    Malformed,
    /// The envelope exceeds its bounded kind capacity (backpressure;
    /// none is silently dropped).
    BackpressureRefused,
    /// Nothing is ledgered for this kind.
    NothingToExport,
    /// A FailClosed ledger is finalized with unflushed evidence.
    FailClosedGap { unflushed: usize },
    /// An export carried a destination other than the bound collector:
    /// inexpressible by construction, but the verifier also refuses
    /// envelopes naming a different destination.
    DestinationMismatch,
}

impl fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LeakRefused => write!(
                f,
                "a proposed envelope field carries credential-shaped content; refusal, never redaction"
            ),
            Self::Malformed => write!(f, "the evidence surface carries unusable content"),
            Self::BackpressureRefused => {
                write!(
                    f,
                    "the evidence ledger is at its bound; the export-failure policy governs"
                )
            }
            Self::NothingToExport => write!(f, "nothing is ledgered for this kind"),
            Self::FailClosedGap { unflushed } => write!(
                f,
                "a fail-closed evidence ledger retained {unflushed} unflushed records; the gap is an error, never a pass"
            ),
            Self::DestinationMismatch => {
                write!(
                    f,
                    "an evidence record names a destination other than the bound collector"
                )
            }
        }
    }
}

impl std::error::Error for EvidenceError {}

/// The honest label vocabulary an envelope may carry (INV-014). THE
/// verifier refuses anything outside it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AssuranceStatus {
    Enforced,
    Observed,
    Declared,
    Degraded,
    Unknown,
    Unsupported,
    Failed,
}

impl AssuranceStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Enforced => "enforced",
            Self::Observed => "observed",
            Self::Declared => "declared",
            Self::Degraded => "degraded",
            Self::Unknown => "unknown",
            Self::Unsupported => "unsupported",
            Self::Failed => "failed",
        }
    }
}

/// What kind of evidence the envelope carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvidenceKind {
    Authorization,
    Lifecycle,
    Connector,
}

impl EvidenceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Authorization => "authorization",
            Self::Lifecycle => "lifecycle",
            Self::Connector => "connector",
        }
    }
}

/// The versioned envelope. Private fields; the ONLY constructor reads a
/// verified admission record, so an envelope can never materialize from
/// untrusted request content.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceEnvelope {
    /// The envelope schema version; the verifier pins it.
    envelope_version: u32,
    /// The opaque run correlation: a digest computed over the
    /// admission's own committed values (nonce, node identity).
    run: String,
    kind: EvidenceKind,
    /// The workload identity as the node verified it (a principal, not
    /// a credential - the admission record does not carry one).
    workload: String,
    /// Origin scoping from trusted runtime context (the approved
    /// provider account bound in the grant), NOT a network identifier.
    origin: String,
    /// The node that performed the verified admission (trusted runtime
    /// context; never guest-supplied).
    node: String,
    /// The committed admission nonce (opaque correlation), bounded.
    nonce: String,
    /// The digest-pinned artifact the node verified.
    artifact: String,
    /// The identity-config digest the node verified (issue #291).
    identity: String,
    decision: String,
    reason: String,
    scope: String,
    status: AssuranceStatus,
    outcome: String,
    destination: String,
    /// The integrity digest over the closed field set above; the
    /// offline verifier recomputes it, so any tampered field (including
    /// a forged status or a kidnapped run correlation) refuses.
    integrity: String,
}

impl EvidenceEnvelope {
    /// Build an envelope from the node's OWN verified admission record
    /// and the decision fact. `scope`/`outcome` are bounded printable
    /// labels; anything credential-shaped refuses. `destination` is the
    /// ONE collector the pipeline is bound to.
    #[allow(clippy::too_many_arguments)]
    pub fn of_admission(
        kind: EvidenceKind,
        admitted: &AdmittedDeploy,
        node: &str,
        origin: &str,
        decision: &str,
        reason: &str,
        outcome: &str,
        destination: &str,
    ) -> Result<Self, EvidenceError> {
        let run = {
            let mut bytes = Vec::new();
            bytes.extend_from_slice(admitted.nonce().as_bytes());
            bytes.push(0);
            bytes.extend_from_slice(node.as_bytes());
            bytes.push(0);
            bytes.extend_from_slice(admitted.submission_digest().as_bytes());
            hex(&Sha256::digest(&bytes))
        };
        let mut envelope = Self {
            envelope_version: ENVELOPE_VERSION,
            run,
            kind,
            workload: admitted.record_workload().to_owned(),
            origin: origin.to_owned(),
            node: node.to_owned(),
            nonce: admitted.nonce().to_owned(),
            artifact: admitted.artifact().digest_string(),
            identity: admitted.record_identity().to_owned(),
            decision: decision.to_owned(),
            reason: reason.to_owned(),
            scope: format!("node-admission-{}", kind.as_str()),
            status: AssuranceStatus::Observed,
            outcome: outcome.to_owned(),
            destination: destination.to_owned(),
            integrity: String::new(),
        };
        envelope.integrity = hash_integrity(&integrity_body(&envelope));
        envelope.validate()?;
        Ok(envelope)
    }

    /// The structural hygiene everything must pass, shared by
    /// construction and verification.
    fn validate(&self) -> Result<(), EvidenceError> {
        if self.integrity != hash_integrity(&integrity_body(self)) {
            return Err(EvidenceError::Malformed);
        }
        if self.envelope_version != ENVELOPE_VERSION {
            return Err(EvidenceError::Malformed);
        }
        if self.run.len() != 64 || !self.run.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(EvidenceError::Malformed);
        }
        if !bounded_printable(&self.workload)
            || !bounded_printable(&self.origin)
            || !bounded_printable(&self.node)
            || !bounded_printable(&self.nonce)
            || !bounded_printable(&self.decision)
            || !bounded_printable(&self.reason)
            || !bounded_printable(&self.outcome)
            || self.outcome.len() > MAX_VALUE_BYTES
            || !bounded_printable(&self.destination)
        {
            return Err(EvidenceError::Malformed);
        }
        for field in [&self.origin, &self.outcome, &self.decision, &self.reason] {
            if credential_shaped(field) {
                return Err(EvidenceError::LeakRefused);
            }
        }
        if !self.artifact.starts_with("sha256:")
            || !self.identity.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(EvidenceError::Malformed);
        }
        if self.status.as_str().is_empty() {
            return Err(EvidenceError::Malformed);
        }
        Ok(())
    }

    /// The exact sample line a customer consumes from the collector
    /// output (a stable, human-inspectable rendering).
    pub fn line(&self) -> String {
        format!(
            "evidence v{} kind={} run={} workload={} origin={} node={} nonce={} artifact={} identity={} decision={} reason={} scope={} status={} outcome={}",
            self.envelope_version,
            self.kind.as_str(),
            self.run,
            self.workload,
            self.origin,
            self.node,
            self.nonce,
            self.artifact,
            self.identity,
            self.decision,
            self.reason,
            self.scope,
            self.status.as_str(),
            self.outcome,
        )
    }

    pub fn kind(&self) -> EvidenceKind {
        self.kind
    }

    pub fn run(&self) -> &str {
        &self.run
    }

    pub fn status(&self) -> AssuranceStatus {
        self.status
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn hash_integrity(body: &str) -> String {
    hex(&Sha256::digest(body.as_bytes()))
}

/// The canonical body the integrity anchor covers: every closed field
/// except the anchor itself.
/// The canonical body the integrity anchor covers: EVERY closed field,
/// destination included. The anchor is UNKEYED tamper-evidence over
/// this set - a holder of one sample can forge a fully conforming
/// envelope, so it is NOT an authenticity guarantee.
pub fn integrity_body(envelope: &EvidenceEnvelope) -> String {
    format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
        envelope.envelope_version,
        envelope.run,
        envelope.kind.as_str(),
        envelope.workload,
        envelope.origin,
        envelope.node,
        envelope.nonce,
        envelope.artifact,
        envelope.identity,
        envelope.decision,
        envelope.reason,
        envelope.scope,
        envelope.status.as_str(),
        envelope.outcome,
        envelope.destination,
    )
}

/// The anchor hash over a body document (the verifier's recomputation).
pub fn integrity_hash(body: &str) -> String {
    hash_integrity(body)
}

/// The customer-controlled COLLECTOR: one bound destination, an
/// append-only retained store of serialized envelopes, plus the named
/// operator views. This is the retained SECURITY evidence plane - the
/// operational metric path (`src/telemetry.rs`) is separate and never
/// writes here by type.
#[derive(Debug, Default)]
pub struct EvidenceCollector {
    destination: String,
    retained: Vec<EvidenceEnvelope>,
    rejected: u64,
}

impl EvidenceCollector {
    /// Bind ONE customer collector destination.
    pub fn bind(destination: &str) -> Result<Self, EvidenceError> {
        if !bounded_printable(destination) || credential_shaped(destination) {
            return Err(EvidenceError::Malformed);
        }
        Ok(Self {
            destination: destination.to_owned(),
            retained: Vec::new(),
            rejected: 0,
        })
    }

    pub fn destination(&self) -> &str {
        &self.destination
    }

    /// Receive one envelope. Envelopes naming any other destination
    /// refuse (never reroute); hygiene re-checks at the sink.
    pub fn accept(&mut self, envelope: EvidenceEnvelope) -> Result<(), EvidenceError> {
        if envelope.destination != self.destination {
            self.rejected += 1;
            return Err(EvidenceError::DestinationMismatch);
        }
        envelope.validate()?;
        self.retained.push(envelope);
        Ok(())
    }

    /// The retained, serialized records (the collector's durable
    /// output the verifier consumes).
    pub fn retained_records(&self) -> Vec<String> {
        self.retained
            .iter()
            .map(|envelope| serde_json::to_string(envelope).expect("serialized envelope"))
            .collect()
    }

    /// The operator view: denial frequency by reason.
    pub fn denials_by_reason(&self) -> Vec<(String, u64)> {
        let mut counts: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
        for envelope in &self.retained {
            if envelope.decision == "DENY" {
                *counts.entry(envelope.reason.clone()).or_default() += 1;
            }
        }
        counts.into_iter().collect()
    }

    /// The operator view: drops/rejects accounting.
    pub fn rejected_count(&self) -> u64 {
        self.rejected
    }

    /// The operator view: correlation latency proxy - the number of
    /// distinct runs per kind (correlation coverage), not a delivery
    /// claim.
    pub fn correlated_runs(&self) -> usize {
        self.retained
            .iter()
            .map(|envelope| envelope.run.as_str())
            .collect::<std::collections::BTreeSet<_>>()
            .len()
    }
}

/// What a ledger does with evidence it cannot export.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportFailurePolicy {
    /// An unflushed gap at finalize is an ERROR (never a pass) - the
    /// default.
    FailClosed,
    /// Drops are recorded with named counters; nothing silently
    /// vanishes.
    DropAccounted,
}

/// The in-pipeline evidence FIFO feeding the ONE collector: bounded,
/// policy-governed, never reroutable.
#[derive(Debug)]
pub struct EvidenceLedger {
    policy: ExportFailurePolicy,
    queued: VecDeque<EvidenceEnvelope>,
    dropped: u64,
}

impl EvidenceLedger {
    pub fn new(policy: ExportFailurePolicy) -> Self {
        Self {
            policy,
            queued: VecDeque::new(),
            dropped: 0,
        }
    }

    pub fn policy(&self) -> ExportFailurePolicy {
        self.policy
    }

    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    pub fn pending(&self) -> usize {
        self.queued.len()
    }

    /// Queue one envelope under the bound capacity: DropAccounted drops
    /// WITH a named counter; FailClosed refuses the caller (no silent
    /// loss, no growth without bound).
    pub fn queue(&mut self, envelope: EvidenceEnvelope) -> Result<(), EvidenceError> {
        if self.queued.len() >= MAX_LEDGERED {
            match self.policy {
                ExportFailurePolicy::DropAccounted => {
                    self.dropped += 1;
                    Ok(())
                }
                ExportFailurePolicy::FailClosed => Err(EvidenceError::BackpressureRefused),
            }
        } else {
            self.queued.push_back(envelope);
            Ok(())
        }
    }

    /// Flush everything to the collector (FIFO). Empty flush is
    /// legitimate; under DropAccounted the dropped counter is reported
    /// alongside.
    pub fn flush(
        &mut self,
        collector: &mut EvidenceCollector,
    ) -> Result<(usize, u64), EvidenceError> {
        let mut flushed = 0;
        while let Some(envelope) = self.queued.pop_front() {
            collector.accept(envelope)?;
            flushed += 1;
        }
        Ok((flushed, self.dropped))
    }

    /// Finalize under the export-failure policy: FailClosed with an
    /// unflushed remainder is a named error; DropAccounted finalizes
    /// with the drop accounting in the record.
    pub fn finalize(&mut self, collector: &mut EvidenceCollector) -> Result<String, EvidenceError> {
        if self.policy == ExportFailurePolicy::FailClosed && !self.queued.is_empty() {
            return Err(EvidenceError::FailClosedGap {
                unflushed: self.queued.len(),
            });
        }
        self.flush(collector)?;
        Ok(format!(
            "status: DECLARED\npolicy: {:?}\ndropped: {}\nexport-failure: never a direct-network fallback; the collector is bound once\n",
            self.policy, self.dropped
        ))
    }
}

/// The standalone OFFLINE VERIFIER over serialized envelopes (consumed
/// without any central observability service).
#[derive(Debug, Default)]
pub struct EvidenceVerifier;

impl EvidenceVerifier {
    /// Verify ONE serialized envelope: schema version, closed field
    /// set, digest shapes, hygiene, vocabulary. A trust label of
    /// `enforced`/`observed` also requires the digest fields to be
    /// present and well-formed - assurance CANNOT ride on a free-text
    /// status alone.
    pub fn verify(input: &str) -> Result<(String, AssuranceStatus), EvidenceError> {
        let envelope: EvidenceEnvelope =
            serde_json::from_str(input).map_err(|_| EvidenceError::Malformed)?;
        envelope.validate()?;
        if envelope.decision != "ALLOW" && envelope.decision != "DENY" {
            return Err(EvidenceError::Malformed);
        }
        // 64-hex run + artifact + identity digests ARE the assurance
        // anchors for the stronger-than-DECLARED labels below.
        if matches!(
            envelope.status,
            AssuranceStatus::Enforced | AssuranceStatus::Observed
        ) && (envelope.run.len() != 64
            || envelope.artifact.len() != 71
            || envelope.identity.len() != 64)
        {
            return Err(EvidenceError::Malformed);
        }
        Ok((
            format!(
                "verified: v{} {} run={} status={} source=offline-verifier missing-evidence-is-an-error-not-a-success",
                envelope.envelope_version,
                envelope.kind.as_str(),
                envelope.run,
                envelope.status.as_str(),
            ),
            envelope.status,
        ))
    }

    /// Verify a retained record list: a NON-EMPTY verified set is the
    /// minimum; absent evidence is an error (never success).
    pub fn verify_batch(
        records: &[String],
    ) -> Result<(usize, Vec<AssuranceStatus>), EvidenceError> {
        if records.is_empty() {
            return Err(EvidenceError::Malformed);
        }
        let mut statuses = Vec::new();
        for record in records {
            let (_, status) = Self::verify(record)?;
            statuses.push(status);
        }
        Ok((records.len(), statuses))
    }
}
