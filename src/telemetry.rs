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
//!   BODIES have no surface. LIMIT DISCLOSURE: values are bounded
//!   printable text and attribute names are fixed, so arbitrary
//!   printable content (e.g. colon-free base64) under a valid name is
//!   NOT structurally refused — the emission producer is host code,
//!   and this layer is defense-in-depth, not a payload firewall.
//! - **Leak defense at the emit boundary.** Attribute values refuse
//!   `scheme://` references and ANY colon-shaped form (credential
//!   shapes ride either); multi-byte content refuses in full —
//!   refusal, never redaction.
//! - **One collector, bound at buffer construction.** The endpoint is
//!   a validated type bound ONCE (`with_collector`); exports take no
//!   per-call destination and no direct-network fallback surface
//!   exists (INV-002/005 — a sink failure is backpressure and a named
//!   drop class, never a redirection).
//! - **Lifetime-bounded cardinality, layer-enforced.** The buffer owns
//!   a per-kind DISTINCT-TUPLE ledger checked at buffer time — the
//!   collector dimension space is bounded for the buffer's lifetime,
//!   with no caller attestation involved.
//! - **Honest records** (INV-014): export reports are DECLARED with
//!   named drop/backpressure accounting; nothing claims delivery
//!   beyond the recorded sink interactions.
//!
//! INV-015: the OTLP shape is consumed as configuration; no vendor
//! SDK or network client exists in this layer.

use std::collections::{BTreeMap, BTreeSet};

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

/// The configured collector endpoint. Private fields; a FORGED FIELD
/// literal cannot exist (compile-fail), and construction is validated.
/// The pipeline binds exactly ONE at buffer construction:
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
    /// Emit a signal: the kind's vocabulary and validated,
    /// leak-refused values. Cardinality IS NOT checked here — the
    /// buffer's lifetime ledger owns it at buffer() time (a
    /// caller-attested count would be advisory only; hiding that in
    /// the signal constructor was the fresh-review HIGH).
    pub fn emit(
        kind: SignalKind,
        attributes: Vec<(String, String)>,
    ) -> Result<Self, TelemetryError> {
        let entry = ATTRIBUTES
            .iter()
            .find(|(identifier, _, _)| *identifier == kind.as_str())
            .expect("every kind has a vocabulary");
        if attributes.len() > MAX_ATTRIBUTES {
            return Err(TelemetryError::MalformedSignal);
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

/// The bounded per-kind FIFO buffer feeding the ONE collector bound at
/// construction. Lifetime-cardinality enforcement lives here: the
/// buffer owns a per-kind DISTINCT-TUPLE ledger (the tracking the
/// emit-time parameter could not honestly carry), so the collector
/// dimension space is bounded for the buffer's lifetime — no caller
/// self-attestation involved.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct TelemetryBuffer {
    endpoint: Option<CollectorEndpoint>,
    buffered: BTreeMap<&'static str, Vec<TelemetrySignal>>,
    dimensions: BTreeMap<&'static str, BTreeSet<String>>,
    dropped: u64,
    exported: u64,
}

impl TelemetryBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Bind the ONE configured collector. The endpoint is a structurally
    /// validated type; binding at construction makes "one configured
    /// collector" a property of the buffer rather than a per-call
    /// parameter (the fresh-review MEDIUM: a per-call endpoint was an
    /// in-process redirect surface).
    pub fn with_collector(endpoint: CollectorEndpoint) -> Self {
        Self {
            endpoint: Some(endpoint),
            buffered: BTreeMap::new(),
            dimensions: BTreeMap::new(),
            dropped: 0,
            exported: 0,
        }
    }

    /// The bound collector, if any.
    pub fn collector(&self) -> Option<&CollectorEndpoint> {
        self.endpoint.as_ref()
    }

    /// Buffer one signal. Enforced bounds, in order: the per-kind
    /// LIFETIME distinct-tuple ledger (collector cardinality is bounded
    /// for the buffer's lifetime), then the FIFO bound — a full buffer
    /// REFUSES (backpressure, named drop accounting). No direct-network
    /// fallback surface exists.
    pub fn buffer(&mut self, signal: TelemetrySignal) -> Result<(), TelemetryError> {
        let entry = ATTRIBUTES
            .iter()
            .find(|(identifier, _, _)| *identifier == signal.kind.as_str())
            .expect("every kind has a vocabulary");
        let dimensions = self.dimensions.entry(signal.kind.as_str()).or_default();
        for (name, value) in signal.attributes() {
            let tuple = format!("{}={}", name, value);
            if !dimensions.contains(&tuple) && dimensions.len() >= entry.2 {
                return Err(TelemetryError::CardinalityCapRefused);
            }
            dimensions.insert(tuple);
        }
        let lane = self.buffered.entry(signal.kind.as_str()).or_default();
        if lane.len() >= MAX_BUFFERED_PER_KIND {
            self.dropped += 1;
            return Err(TelemetryError::BackpressureRefused);
        }
        lane.push(signal);
        Ok(())
    }

    /// The lifetime distinct-dimension count per kind.
    pub fn dimensions_per_kind(&self, kind: SignalKind) -> usize {
        self.dimensions
            .get(kind.as_str())
            .map_or(0, |set| set.len())
    }

    /// The buffered count per kind.
    pub fn per_kind(&self, kind: SignalKind) -> usize {
        self.buffered.get(kind.as_str()).map_or(0, Vec::len)
    }

    /// Export one batch for a kind: FIFO, bounded by the requested
    /// count (a zero batch refuses — an empty DECLARED record would be
    /// odd accounting), ONLY to the collector bound at construction. No
    /// per-call endpoint parameter exists, so an in-process redirect is
    /// inexpressible here.
    pub fn export(
        &mut self,
        kind: SignalKind,
        batch: usize,
    ) -> Result<ExportReport, TelemetryError> {
        if batch == 0 {
            return Err(TelemetryError::MalformedSignal);
        }
        let (host, port) = self
            .endpoint
            .as_ref()
            .map(|endpoint| (endpoint.host.clone(), endpoint.port))
            .ok_or(TelemetryError::MalformedSignal)?;
        let lane = self.buffered.entry(kind.as_str()).or_default();
        if lane.is_empty() {
            return Err(TelemetryError::NothingToExport);
        }
        let take = batch.min(lane.len());
        let report = ExportReport {
            kind,
            host,
            port,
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
            "status: DECLARED\nexport: {} signals of kind {} to configured collector\nremaining-buffered: {}\ncounts: dropped={} exported-lifetime={}\ncoverage: configured-collector-only; no-direct-network-fallback; redaction-enforced-at-emit; lifetime-bounded-cardinality\n",
            self.exported_signals,
            self.kind.as_str(),
            self.remaining,
            self.dropped_total,
            self.exported_total,
        )
    }
}
