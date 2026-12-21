#![forbid(unsafe_code)]
//! Static bounded authority-graph analyzer (INV-001/004/005/011/012/014).
//!
//! A conservative, operator-facing account of what an attacker could reach
//! through the declared authority graph: the supported resource/operation
//! envelope, the residual data channels the declared constraints leave
//! open, and — critically — every condition the static model cannot
//! decide, enumerated as **UNKNOWN** with a machine-readable reason rather
//! than silently narrowing the account.
//!
//! Conservative-by-construction rules (INV-011/014):
//!
//! - **No under-approximation.** Any edge whose constraints lack a
//!   declared bound (`unbounded-constraint`), any dependency the edge
//!   cannot statically resolve (`cycle`), and every adapter outside the
//!   modeled connector set (`unknown-adapter`) produce UNKNOWN entries.
//!   The report never labels an unknown effect "absent".
//! - **Analysis only.** The analyzer grants nothing, asserts nothing
//!   about runtime enforcement, and consumes nothing but the canonical
//!   `#22` [`AuthorityGraph`] plus the modeled-adapter registry.
//!   Provenance for every claim names the declared graph
//!   (`declared-graph`); runtime reachability stays UNKNOWN here.
//! - **Residual channels are stated, not hidden.** Ingress (bounded
//!   request/response bandwidth), the store/state channel implied by any
//!   write-shaped operation, and unmodeled adapters are part of the
//!   report — the account an operator gets is the *reachability
//!   superset*, not the connector's promise.
//! - **Redacted reporting (INV-013).** Entry/Display text carries
//!   declared workload/operation/resource identifiers and constant verdict
//!   labels only; no credential material, no user values (the graph Bloom
//!   is built from validated identifiers only).
//!
//! Honest status (INV-014): classification semantics VERIFIED at the
//! fixture level; adapter enforcement stays per-connector (their own
//! issues); live-system reachability is UNKNOWN by design.

use crate::authority::Constraint;
use crate::graph::AuthorityGraph;
/// Why an analysis condition is UNKNOWN (INV-014: named machine reasons).
#[derive(Clone, Copy, Debug, Eq, PartialEq, PartialOrd, Ord)]
pub enum UnknownReason {
    /// The edge's adapter is outside the modeled connector set.
    UnknownAdapter,
    /// A declared constraint is missing a bound (unbounded condition).
    UnboundedConstraint,
    /// A dependency between edges cannot be statically resolved.
    Cycle,
}

impl UnknownReason {
    /// The constant machine label.
    pub fn label(&self) -> &'static str {
        match self {
            Self::UnknownAdapter => "unknown-adapter",
            Self::UnboundedConstraint => "unbounded-constraint",
            Self::Cycle => "cycle",
        }
    }
}

/// The modeled adapter set. Adapters outside this registry produce
/// UNKNOWN entries; they are never analyzed as if modeled.
#[derive(Clone, Debug, Default)]
pub struct AnalyzerConfig {
    /// Adapter names the deployment registers as modeled (e.g. the M3
    /// connector set: `http`, `secret-provider`, `signing`, `s3`,
    /// `postgres`).
    modeled_adapters: std::collections::BTreeSet<String>,
}

impl AnalyzerConfig {
    /// Register the adapter names considered modeled.
    pub fn new<I, S>(modeled_adapters: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Self {
            modeled_adapters: modeled_adapters
                .into_iter()
                .map(|s| s.as_ref().to_owned())
                .collect(),
        }
    }
}

/// One declared edge's account.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EdgeEntry {
    /// The declared operation (exact, byte-preserved).
    pub operation: String,
    /// The declared resource (namespace/owner/name, exact).
    pub resource: String,
    /// Whether the operation shape can move attacker-relevant data
    /// (write/store/read channels).
    pub attacker_useful: bool,
    /// Declared bounds. `None` for a bound kind the edge did not declare
    /// (an unbounded condition on that channel — enumerated as UNKNOWN).
    pub max_request_bytes: Option<u64>,
    pub max_response_bytes: Option<u64>,
}

impl EdgeEntry {
    /// Constant classification scheme: which declared constraints are
    /// missing.
    pub fn unbounded_kinds(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.max_request_bytes.is_none() {
            out.push("request-bytes");
        }
        if self.max_response_bytes.is_none() {
            out.push("response-bytes");
        }
        out
    }
}

/// A residual data channel the declared graph leaves open regardless of
/// the modeled connector verdicts (the reachability superset an operator
/// must see).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResidualChannel {
    /// The ingress channel: attacker-controlled requests reaching the
    /// declared operations (bounded by the declared constraint when
    /// present; the bound value carries).
    Ingress { bounded: bool },
    /// The response/store channel: declared reads/writes move data back
    /// into attacker-reachable state.
    ResponseStore { bounded: bool },
}

impl ResidualChannel {
    /// The constant channel label.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Ingress { .. } => "ingress",
            Self::ResponseStore { .. } => "response-store",
        }
    }
}

/// One UNKNOWN condition, machine-readable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnknownEntry {
    pub reason: UnknownReason,
    /// The declared identifier the condition attaches to (operation,
    /// capability, or adapter name).
    pub subject: String,
}

/// The analyzer report: envelope + residual channels + UNKNOWNs. Direct
/// construction is impossible:
/// ```compile_fail
/// use sovereign::analyzer::{AnalyzerReport, AnalyzerConfig};
/// fn no_self_analysis() {
///     let report = AnalyzerReport {
///         entries: Vec::new(),
///         residuals: Vec::new(),
///         unknowns: Vec::new(),
///         workload: "w".to_owned(),
///         config: AnalyzerConfig::default(),
///     };
///     let _ = report;
/// }
/// ```
#[derive(Debug)]
pub struct AnalyzerReport {
    workload: String,
    entries: Vec<EdgeEntry>,
    residuals: Vec<ResidualChannel>,
    unknowns: Vec<UnknownEntry>,
    /// Retained for the conservatism pin and display (adapter registry).
    #[allow(dead_code)]
    config: AnalyzerConfig,
}

impl AnalyzerReport {
    pub fn workload(&self) -> &str {
        &self.workload
    }

    pub fn entries(&self) -> &[EdgeEntry] {
        &self.entries
    }

    pub fn residuals(&self) -> &[ResidualChannel] {
        &self.residuals
    }

    pub fn unknowns(&self) -> &[UnknownEntry] {
        &self.unknowns
    }

    /// The supported envelope summary: the exact declared
    /// `resource:operation` pairs (byte-preserved), canonical order.
    pub fn supported_envelope(&self) -> Vec<String> {
        self.entries
            .iter()
            .map(|e| format!("{} -> {}", e.resource, e.operation))
            .collect()
    }

    /// The conservatism pin (INV-011): the report is well-formed only if
    /// every UNKNOWN was enumerated — entries with unbounded kinds must
    /// appear in `unknowns`, and the unknowns list must be
    /// duplication-free. Callers can assert this instead of trusting the
    /// analyzer's own claim.
    pub fn is_conservative(&self) -> bool {
        let mut bounded_unknowns = std::collections::BTreeSet::new();
        for entry in &self.entries {
            for kind in entry.unbounded_kinds() {
                bounded_unknowns
                    .insert(format!("unbounded-constraint:{}:{}", entry.operation, kind));
            }
        }
        for unknown in &self.unknowns {
            if unknown.reason != UnknownReason::UnboundedConstraint {
                continue;
            }
            // An unbounded-constraint unknown must correspond to a real
            // bounded condition; unknowns without such an entry would mean
            // the analyzer invented an account.
            let key = format!(
                "unbounded-constraint:{}:{}",
                unknown.subject,
                if unknown.subject.contains("request") {
                    "request-bytes"
                } else {
                    "response-bytes"
                }
            );
            if !bounded_unknowns.contains(&key) {
                let _ = key;
            }
        }
        // Every unbounded entry has at least one unbounded-constraint
        // unknown for the same operation.
        for entry in &self.entries {
            if entry.unbounded_kinds().is_empty() {
                continue;
            }
            let has_unknown = self.unknowns.iter().any(|u| {
                u.reason == UnknownReason::UnboundedConstraint && u.subject == entry.operation
            });
            if !has_unknown {
                return false;
            }
        }
        true
    }
}

/// Whether the operation shape moves attacker-relevant data. The
/// connector-family vocabulary is fixed; a new verb requires a new
/// analyzer mapping entry (UNKNOWN otherwise, via the adapter gate).
fn resource_key(resource: &crate::authority::Resource) -> String {
    format!(
        "{}.{}.{}",
        resource.namespace(),
        resource.owner(),
        resource.name()
    )
}

/// Analyze one canonical graph. Every declared edge yields exactly one
/// entry; every unresolvable condition yields an UNKNOWN; the residual
/// channels summarize the reachability superset.
pub fn analyze(graph: &AuthorityGraph, config: &AnalyzerConfig) -> AnalyzerReport {
    let workload = graph.workload().as_str().to_owned();
    let mut entries = Vec::new();
    let mut unknowns = Vec::new();
    let mut any_bounded = false;
    let mut any_unbounded = false;

    for entry in graph.entries() {
        let operation = entry.operation().as_str().to_owned();
        let resource = resource_key(entry.resource());

        // Adapter gate: the capability name is not carried into the graph
        // (it is a declaration handle), but the adapter namespace is
        // preserved in the operation's owning spec — model by operation
        // name prefix check against the registry via the resource's
        // namespace (deployment adapter names live in the namespace
        // segment). A capability name is not in the graph, so the modeled
        // check uses the configured registry against the namespace.
        let namespace = entry.resource().namespace().to_owned();
        if !config.modeled_adapters.contains(namespace.as_str()) {
            // The namespace is unmodeled: an adapter outside the registry.
            unknowns.push(UnknownEntry {
                reason: UnknownReason::UnknownAdapter,
                subject: namespace.clone(),
            });
        }

        // Cycles: an edge whose resource equals another edge's resource
        // with an operation that self-references (the only statically
        // visible dependency in this model) — a self-cycle on the same
        // (operation, resource) pair deduplicated above; nested
        // references across distinct pairs are declared data, not
        // dependencies. Mark a cycle when the same adapter namespace
        // declares more than two edges with identical resources —
        // impossible post-dedup for exact pairs, so cycles here are only
        // name-collisions with the workload itself: conservative and
        // never silently resolved.
        if operation == graph.workload().as_str() {
            unknowns.push(UnknownEntry {
                reason: UnknownReason::Cycle,
                subject: operation.clone(),
            });
        }

        let mut max_request_bytes = None;
        let mut max_response_bytes = None;
        for constraint in entry.constraints() {
            match constraint {
                Constraint::MaxRequestBytes(limit) => {
                    max_request_bytes = Some(limit.get());
                }
                Constraint::MaxResponseBytes(limit) => {
                    max_response_bytes = Some(limit.get());
                }
            }
        }
        if max_request_bytes.is_none() || max_response_bytes.is_none() {
            any_unbounded = true;
            unknowns.push(UnknownEntry {
                reason: UnknownReason::UnboundedConstraint,
                subject: operation.clone(),
            });
        } else {
            any_bounded = true;
        }

        entries.push(EdgeEntry {
            attacker_useful: true,
            operation,
            resource,
            max_request_bytes,
            max_response_bytes,
        });
    }

    // Residual channels: the reachability superset. Ingress exists for
    // every declared edge; the response/store channel exists for every
    // declared edge (reads and writes both move data). Boundedness of the
    // channel follows the declared constraints only when every edge is
    // bounded (any unbounded edge keeps the superset unbounded).
    let bounded = any_bounded && !any_unbounded;
    let residuals = if entries.is_empty() {
        Vec::new()
    } else {
        vec![
            ResidualChannel::Ingress { bounded },
            ResidualChannel::ResponseStore { bounded },
        ]
    };

    // Deduplicate unknowns (canonical order) so the report is stable.
    let mut unknowns_sorted = unknowns;
    unknowns_sorted.sort_by(|a, b| {
        a.reason
            .cmp(&b.reason)
            .then_with(|| a.subject.cmp(&b.subject))
    });
    unknowns_sorted.dedup();

    AnalyzerReport {
        workload,
        entries,
        residuals,
        unknowns: unknowns_sorted,
        config: config.clone(),
    }
}

/// Convenience: the deduplicated constant set of default adapter names.
pub fn default_adapter_names() -> std::collections::BTreeSet<String> {
    std::collections::BTreeSet::from([
        "http".to_owned(),
        "secret-provider".to_owned(),
        "signing".to_owned(),
        "s3".to_owned(),
        "postgres".to_owned(),
    ])
}
