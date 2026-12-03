#![forbid(unsafe_code)]
//! Observed development usage: candidate authority WITH provenance
//! (INV-014/015).
//!
//! Observed traffic can suggest permissions but cannot establish
//! complete requirements or authorize production access.
//!
//! - **OBSERVED is the only class here.** Every report row is OBSERVED:
//!   what was seen, linked to its provenance. The report never claims
//!   completeness, never claims permission, and its candidates are a
//!   DRAFT for human-authored policy — no path from a candidate to a
//!   grant, token or lease exists in this module.
//! - **Only observed paths appear.** The report is the literal
//!   observation set: no interpolation, no generalization, no verb
//!   invented from a different record, no wildcard filled in. A path or
//!   verb carrying a wildcard refuses at record time (a wildcard is a
//!   generalization, not an observation).
//! - **Malicious observations cannot forge the report.** Each record
//!   carries provenance (workload, session, ordinal) that must agree
//!   with the accumulator's per-session ordinal sequence; record
//!   surfaces are bounded printable text with the record-line prefixes
//!   and assurance vocabulary refused (the #56 surface contract).
//! - INV-015: nothing references any provider.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use sha2::{Digest, Sha256};

pub const MAX_OBSERVATIONS: usize = 128;
pub const MAX_NOTE_BYTES: usize = 256;
/// The one class every row and the report carry (INV-014).
pub const OBSERVED_STATUS: &str = "OBSERVED";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LearnError {
    /// The record surface carries unusable content: unbounded length,
    /// control characters, forged record-line prefixes, assurance
    /// vocabulary, or a wildcard in a path/verb.
    MalformedObservation,
    /// The provenance disagrees with the accumulator's session
    /// sequence (a forged ordinal).
    ProvenanceMismatch,
    /// The observation log is full.
    LogFull,
    /// The accumulator was reused across workloads without isolation.
    WorkloadMismatch,
}

impl fmt::Display for LearnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedObservation => write!(
                f,
                "an observation carries unusable content for the record surface"
            ),
            Self::ProvenanceMismatch => {
                write!(
                    f,
                    "the observation's provenance disagrees with the session sequence"
                )
            }
            Self::LogFull => write!(f, "the observation log is at its bound"),
            Self::WorkloadMismatch => {
                write!(
                    f,
                    "the accumulator is workload-scoped; a foreign workload refused"
                )
            }
        }
    }
}

impl Error for LearnError {}

/// The #56-style record-surface contract: bounded printable ASCII, and
/// neither record-line prefixes nor assurance vocabulary — matched
/// CASE-INSENSITIVELY (an uppercase form of assurance vocabulary must
/// not ride into a row).
fn usable(value: &str, reserved: &[&str]) -> bool {
    !value.is_empty()
        && value.len() <= MAX_NOTE_BYTES
        && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
        && !reserved
            .iter()
            .any(|prefix| value.to_ascii_lowercase().contains(prefix))
}

/// A verb is a TOKEN (no spaces, no delimiters): multi-token verbs
/// would make the row serialization ambiguous between the path and the
/// verb field.
fn is_verb(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

const RESERVED: [&str; 6] = [
    "status:",
    "observed[",
    "candidate[",
    "verified",
    "granted",
    "production-equivalent",
];

/// One observed development operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsageObservation {
    path: String,
    verb: String,
    note: String,
    provenance: Provenance,
}

impl UsageObservation {
    /// Record one observation: a concrete path, a concrete verb, a
    /// bounded note and full provenance. A wildcard anywhere in the
    /// path or verb refuses — a wildcard is a generalization, not an
    /// observation.
    pub fn observe(
        path: &str,
        verb: &str,
        note: &str,
        provenance: Provenance,
    ) -> Result<Self, LearnError> {
        for field in [path, verb, note] {
            if !usable(field, &RESERVED) {
                return Err(LearnError::MalformedObservation);
            }
        }
        if !is_verb(verb) {
            return Err(LearnError::MalformedObservation);
        }
        const WILDCARD: [&str; 2] = ["*", "{"];
        if WILDCARD
            .iter()
            .any(|marker| path.contains(marker) || verb.contains(marker))
        {
            return Err(LearnError::MalformedObservation);
        }
        Ok(Self {
            path: path.to_owned(),
            verb: verb.to_owned(),
            note: note.to_owned(),
            provenance,
        })
    }

    /// The observed operation path (concrete — wildcards refuse).
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The observed verb (concrete).
    pub fn verb(&self) -> &str {
        &self.verb
    }

    /// The bounded developer note.
    pub fn note(&self) -> &str {
        &self.note
    }

    /// The operation's provenance.
    pub fn provenance(&self) -> &Provenance {
        &self.provenance
    }
}

/// The provenance of one observation: which workload, which dev
/// session, in what order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Provenance {
    workload: String,
    session: String,
    ordinal: u64,
}

impl Provenance {
    pub fn new(workload: &str, session: &str, ordinal: u64) -> Result<Self, LearnError> {
        for field in [workload, session] {
            if !usable(field, &RESERVED) {
                return Err(LearnError::MalformedObservation);
            }
        }
        Ok(Self {
            workload: workload.to_owned(),
            session: session.to_owned(),
            ordinal,
        })
    }

    pub fn workload(&self) -> &str {
        &self.workload
    }

    pub fn session(&self) -> &str {
        &self.session
    }

    pub fn ordinal(&self) -> u64 {
        self.ordinal
    }
}

/// One observation set row: keyed by the exact (path, verb) pair —
/// multi-verb usage is normal reality and every pair is its own
/// literal row; nothing merges, so the report never invents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedRow {
    verb: String,
    count: u64,
    provenance_sessions: Vec<String>,
}

/// The observation accumulator, workload-scoped: records observations
/// and renders the OBSERVED candidate report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservationLog {
    workload: String,
    rows: BTreeMap<(String, String), ObservedRow>,
    // Per-session next-ordinal expectations (provenance continuity).
    expected: BTreeMap<String, u64>,
    total: u64,
}

impl ObservationLog {
    /// An accumulator scoped to ONE workload.
    pub fn new(workload: &str) -> Result<Self, LearnError> {
        if !usable(workload, &RESERVED) {
            return Err(LearnError::MalformedObservation);
        }
        Ok(Self {
            workload: workload.to_owned(),
            rows: BTreeMap::new(),
            expected: BTreeMap::new(),
            total: 0,
        })
    }

    /// Record one observation. The provenance must name this log's
    /// workload, and each session's ordinals must arrive in sequence
    /// (a forged or replayed ordinal refuses — provenance continuity
    /// is enforced, not transcribed).
    pub fn record(&mut self, observation: UsageObservation) -> Result<(), LearnError> {
        if observation.provenance.workload != self.workload {
            return Err(LearnError::WorkloadMismatch);
        }
        if self.total >= MAX_OBSERVATIONS as u64 {
            return Err(LearnError::LogFull);
        }
        // Provenance continuity: each session's ordinals arrive in
        // sequence; a forged or replayed ordinal refuses WITHOUT
        // consuming anything — and the expected map is read-only
        // until every check passes, so refused records cannot grow it
        // (the fresh-review MEDIUM: an entry inserted before the
        // checks made refused records accumulate invisible state).
        let expected_next = self
            .expected
            .get(&observation.provenance.session)
            .copied()
            .unwrap_or(0);
        if observation.provenance.ordinal != expected_next {
            return Err(LearnError::ProvenanceMismatch);
        }
        let row = self
            .rows
            .entry((observation.path.clone(), observation.verb.clone()))
            .or_insert_with(|| ObservedRow {
                verb: observation.verb.clone(),
                count: 0,
                provenance_sessions: Vec::new(),
            });
        let session = observation.provenance.session.clone();
        if !row.provenance_sessions.contains(&session) {
            row.provenance_sessions.push(session);
        }
        row.count += 1;
        self.expected
            .insert(observation.provenance.session, expected_next + 1);
        self.total += 1;
        Ok(())
    }

    /// The workload this accumulator is scoped to.
    pub fn workload(&self) -> &str {
        &self.workload
    }

    /// The count of observations recorded.
    pub fn total_observations(&self) -> u64 {
        self.total
    }

    /// The OBSERVED candidate report: every row literal, status OBSERVED,
    /// coverage stating that observation is neither completeness nor
    /// permission (INV-014). Candidates are DRAFT data for a
    /// human-authored policy; no authority surface exists here.
    pub fn report(&self) -> String {
        let digest_text = {
            let mut hasher = Sha256::new();
            // Length-prefixed fields: the serialization over the
            // (path, verb) key is INJECTIVE — no two distinct
            // observation sets can share a digest (the fresh-review
            // HIGH: space-joined fields collided a path with a
            // trailing verb token against a split decomposition).
            for ((path, verb), row) in &self.rows {
                hasher.update(format!("{}:{}|", path.len(), path).as_bytes());
                hasher.update(format!("{}:{}|", verb.len(), verb).as_bytes());
                hasher.update(row.count.to_string().as_bytes());
                hasher.update(b"\n");
            }
            hex(&hasher.finalize())
        };
        let mut report = format!(
            "status: {OBSERVED_STATUS}\nworkload: {}\nobservations: {}\ncandidate-digest: {}\n",
            self.workload, self.total, digest_text
        );
        for ((path, verb), row) in &self.rows {
            report.push_str(&format!(
                "candidate: path[{}]={} verb[{}]={} observed={}x sessions={}\n",
                path.len(),
                path,
                verb.len(),
                verb,
                row.count,
                row.provenance_sessions.len(),
            ));
        }
        report.push_str(
            "coverage: observed-development-operations-with-provenance; not-completeness-not-permission-not-production\n",
        );
        report
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
