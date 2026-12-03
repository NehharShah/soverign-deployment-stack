#![forbid(unsafe_code)]
//! OTLP structured telemetry policy: bounded, redacted authorization,
//! lifecycle and connector signals to ONE configured collector
//! (INV-001/005/014).
//!
//! Observability must not become a credential or data-exfiltration
//! path (per docs/enterprise/integrations.md P0 OpenTelemetry row:
//! telemetry is a bounded data-disclosure channel with a fixed
//! collector destination, never a direct-network fallback).
//!
//! - **Fixed, bounded signal vocabulary.** Three signal kinds
//!   (Authorization, Lifecycle, Connector) with an allow-listed
//!   attribute-name set and validated values; free-form payload
//!   bodies refuse — the telemetry surface cannot carry arbitrary
//!   bytes.
//! - **Redaction/leak defense at the emit boundary.** Attribute
//!   values run the bounded-printable contract and REFUSE any
//!   credential-shaped content (a `scheme://` reference of any kind
//!   is a leak target: secret references never enter the buffer at
//!   all — refusal, not redaction).
//! - **One configured collector.** Exports flow only to the endpoint
//!   the operator configured; there is no per-request destination and
//!   no direct-network fallback (INV-002/005 — a sink failure is
//!   backpressure and a named drop class, never a redirection).
//! - **Bounded cardinality.** Per-kind dimension budgets cap distinct
//!   attribute tuples; a signal exceeding the budget refuses rather
//!   than exploding collector cardinality.
//! - **Honest records** (INV-014): export reports are DECLARED with
//!   named drop/backpressure accounting; nothing claims delivery
//!   beyond the recorded sink interactions.
//!
//! INV-015: the OTLP shape is consumed as configuration; no vendor
//! SDK or network client exists in this layer.

use std::collections::BTreeMap;

/// OTLP signal kinds this layer emits — the fixed vocabulary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SignalKind {
    Authorization,
    Lifecycle,
    Connector,
}

impl SignalKind {
    /// The stable OTLP signal identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Authorization => "authorization",
            Self::Lifecycle => "lifecycle",
            Self::Connector => "connector",
        }
    }
}

/// The allowed attribute names per kind (the dimension vocabulary),
/// with the per-kind dimension budgets.
const ATTRIBUTES: [(&str, &[&str], usize); 3] = [
    (
        "authorization",
        &["decision", "principal", "capability", "reason"],
        64,
    ),
    ("lifecycle", &["event", "instance_state", "generation"], 32),
    ("connector", &["connector", "outcome", "reason"], 32),
];

/// The maximum attributes per signal and the maximum value length.
pub const MAX_ATTRIBUTES: usize = 8;
pub const MAX_VALUE_BYTES: usize = 128;
/// The buffer bound per kind (backpressure beyond the bound).
pub const MAX_BUFFERED_PER_KIND: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TelemetryError {
    /// The attribute name is outside the kind's dimension vocabulary.
    UnknownAttribute,
    /// The attribute value would leak credential-shaped content or
    /// carries unusable bytes.
    LeakRefused,
    /// The signal exceeds its kind's cardinality budget.
    CardinalityCapRefused,
    /// The buffer is at its bound: backpressure, never a fallback.
    BackpressureRefused,
    /// The buffer has nothing to export for this kind.
    NothingToExport,
    /// The surface carried unusable content.
    MalformedSignal,
}

impl std::fmt::Display for TelemetryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownAttribute => {
                write!(
                    f,
                    "the attribute is outside the kind's dimension vocabulary"
                )
            }
            Self::LeakRefused => write!(
                f,
                "the attribute value carries credential-shaped content; refusal, never redaction"
            ),
            Self::CardinalityCapRefused => {
                write!(f, "the signal exceeds its kind's cardinality budget")
            }
            Self::BackpressureRefused => {
                write!(
                    f,
                    "the buffer is at its bound; backpressure refuses and no fallback exists"
                )
            }
            Self::NothingToExport => write!(f, "nothing to export for this kind"),
            Self::MalformedSignal => write!(f, "the signal surface carries unusable content"),
        }
    }
}

impl std::error::Error for TelemetryError {}

fn bounded_printable(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_VALUE_BYTES
        && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

/// A credential-shaped value refuses: ANY `scheme://` reference is a
/// leak target, and ANY colon-shaped key/value or address form is
/// refused alongside it (a credential could ride either shape). Secret
/// references and literals never enter the telemetry buffer —
/// refusal, not redaction. Legitimate signal values (decision
/// outcomes, states, reasons) carry no colons.
fn credential_shaped(value: &str) -> bool {
    value.contains(':')
}

/// The one configured collector endpoint. Private fields; no forged
/// endpoint can exist and exports cannot be redirected:
/// ```compile_fail
/// use sovereign::telemetry::CollectorEndpoint;
/// fn redirect() {
///     let endpoint = CollectorEndpoint {
///         host: String::new(),
///     };
///     let _ = endpoint;
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollectorEndpoint {
    host: String,
    port: u16,
}

impl CollectorEndpoint {
    /// The operator-configured collector: bounded printable host,
    /// nonzero port. There is exactly ONE per pipeline.
    pub fn new(host: &str, port: u16) -> Result<Self, TelemetryError> {
        if !bounded_printable(host) || port == 0 {
            return Err(TelemetryError::MalformedSignal);
        }
        Ok(Self {
            host: host.to_owned(),
            port,
        })
    }

    /// The configured host.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The configured port.
    pub fn port(&self) -> u16 {
        self.port
    }
}

/// One bounded redacted telemetry signal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TelemetrySignal {
    kind: SignalKind,
    attributes: BTreeMap<String, String>,
}

impl TelemetrySignal {
    /// Emit a signal: the kind's vocabulary, validated and
    /// leak-refused values, and a per-kind cardinality budget checked
    /// against the dimension table.
    pub fn emit(
        kind: SignalKind,
        attributes: Vec<(String, String)>,
        distinct_so_far: usize,
    ) -> Result<Self, TelemetryError> {
        let entry = ATTRIBUTES
            .iter()
            .find(|(identifier, _, _)| *identifier == kind.as_str())
            .expect("every kind has a vocabulary");
        if attributes.len() > MAX_ATTRIBUTES {
            return Err(TelemetryError::CardinalityCapRefused);
        }
        if distinct_so_far >= entry.2 {
            return Err(TelemetryError::CardinalityCapRefused);
        }
        let mut map = BTreeMap::new();
        for (name, value) in attributes {
            let vocabulary = entry.1.iter().any(|allowed| *allowed == name);
            if !vocabulary {
                return Err(TelemetryError::UnknownAttribute);
            }
            if !bounded_printable(&value) || credential_shaped(&value) {
                return Err(TelemetryError::LeakRefused);
            }
            if map.insert(name, value).is_some() {
                return Err(TelemetryError::MalformedSignal);
            }
        }
        if map.is_empty() {
            return Err(TelemetryError::MalformedSignal);
        }
        Ok(Self {
            kind,
            attributes: map,
        })
    }

    /// The signal kind.
    pub fn kind(&self) -> SignalKind {
        self.kind
    }

    /// The validated attributes.
    pub fn attributes(&self) -> &BTreeMap<String, String> {
        &self.attributes
    }
}

/// The bounded per-kind FIFO buffer feeding the configured collector.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct TelemetryBuffer {
    buffered: BTreeMap<&'static str, Vec<TelemetrySignal>>,
    dropped: u64,
    exported: u64,
}

impl TelemetryBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Buffer one signal. A full buffer REFUSES (backpressure) — no
    /// direct-network fallback surface exists, and the drop counter is
    /// only advanced by an explicit refused signal (named accounting).
    pub fn buffer(&mut self, signal: TelemetrySignal) -> Result<(), TelemetryError> {
        let lane = self.buffered.entry(signal.kind.as_str()).or_default();
        if lane.len() >= MAX_BUFFERED_PER_KIND {
            self.dropped += 1;
            return Err(TelemetryError::BackpressureRefused);
        }
        lane.push(signal);
        Ok(())
    }

    /// The buffered count per kind.
    pub fn per_kind(&self, kind: SignalKind) -> usize {
        self.buffered.get(kind.as_str()).map_or(0, Vec::len)
    }

    /// Export one batch for a kind: FIFO, bounded by the requested
    /// count. The export goes to the ONE configured endpoint (its
    /// identity is part of the report); nothing here ever redirects.
    pub fn export(
        &mut self,
        kind: SignalKind,
        endpoint: &CollectorEndpoint,
        batch: usize,
    ) -> Result<ExportReport, TelemetryError> {
        let lane = self.buffered.entry(kind.as_str()).or_default();
        if lane.is_empty() {
            return Err(TelemetryError::NothingToExport);
        }
        let take = batch.min(lane.len());
        let report = ExportReport {
            kind,
            host: endpoint.host.clone(),
            port: endpoint.port,
            exported_signals: take,
            remaining: lane.len() - take,
            dropped_total: self.dropped,
            exported_total: self.exported + take as u64,
        };
        lane.drain(..take);
        self.exported += take as u64;
        Ok(report)
    }

    /// The lifetime drop counter (named backpressure refusals).
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// The lifetime export counter.
    pub fn exported(&self) -> u64 {
        self.exported
    }
}

/// The export report: what was sent to the configured endpoint, with
/// named accounting (INV-014: DECLARED interactions, never a silent
/// delivery claim).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportReport {
    kind: SignalKind,
    host: String,
    port: u16,
    exported_signals: usize,
    remaining: usize,
    dropped_total: u64,
    exported_total: u64,
}

impl ExportReport {
    /// The signal kind exported.
    pub fn kind(&self) -> SignalKind {
        self.kind
    }

    /// The endpoint now (the collected name — nothing else).
    pub fn endpoint(&self) -> (&str, u16) {
        (&self.host, self.port)
    }

    /// The counts (this batch, remaining buffered, lifetime totals).
    pub fn accounting(&self) -> (usize, usize, u64, u64) {
        (
            self.exported_signals,
            self.remaining,
            self.dropped_total,
            self.exported_total,
        )
    }

    /// The honest record (INV-014).
    pub fn run_record(&self) -> String {
        format!(
            "status: DECLARED\nexport: {} signals of kind {} to configured collector\nremaining-buffered: {}\ncounts: dropped={} exported-lifetime={}\ncoverage: configured-collector-only; no-direct-network-fallback; redaction-enforced-at-emit; bounded-cardinality\n",
            self.exported_signals,
            self.kind.as_str(),
            self.remaining,
            self.dropped_total,
            self.exported_total,
        )
    }
}
