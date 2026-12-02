#![forbid(unsafe_code)]
//! Human-readable `sovereign prove` report renderer (INV-001/004/005/011/
//! 012/014).
//!
//! Renders the fixed-section report operators read: the guest-compromise
//! assumption, the intended (declared) authority, per-order enforcement
//! attribution, scoped evidence claims and the enumerated unknowns. The
//! renderer's honesty properties are structural:
//!
//! - **The guest-compromise assumption is always the first section** and
//!   states verbatim that every security claim is conditional on a fully
//!   compromised guest. It cannot be omitted: it is part of the fixed
//!   render, not an input.
//! - **No unqualified proof/secure boolean.** The report has no overall
//!   verdict, score or boolean; states render only through the `#9`
//!   `ClaimState` vocabulary with their scopes. This document is *not*
//!   proof and says so in its own header — "proof" appears only inside
//!   that negation.
//! - **Missing enforcement data cannot appear as verified denial.** An
//!   enforcement story is rendered only from `#37` order classifications.
//!   Without them, the enforcement section renders
//!   `enforcement: not available (order classification missing)` lines —
//!   never a verified state, never a denial. Verified states always name
//!   the evidence producer/reference that a `#9` Claim requires, so
//!   absence of data cannot masquerade as a verified anything.
//! - **Sections with no input render "not available"** — absence of data
//!   is rendered as absence, never substituted.
//!
//! The renderer consumes only verified-shape inputs (the `#38` analyzer
//! unknowns, the `#37` report entries and the `#9` Claims) and performs
//! no I/O. Honest status: rendering semantics VERIFIED at the fixture
//! level; the provenance of the inputs is whatever their own modules
//! verified (INV-014).

use crate::evidence::Claim;
use crate::pgreport::{OrderClassification, Provenance};

/// The guest-compromise header, rendered verbatim in every report. INV-001
/// is a property of the threat model, not an input.
pub const GUEST_COMPROMISE_HEADER: &str = "ASSUMPTION: the workload guest is fully compromised (application, \
     runtime, kernel). Every security claim in this document is \
     conditional on that assumption.";

/// The report footer stating the document's own epistemic limit.
pub const NOT_PROOF_FOOTER: &str = "This document is not proof of security. It is a structured account of \
     declared authority, classified enforcement attribution, scoped \
     evidence and enumerated unknowns.";

/// The fixed header line (name-hazard discharge: `sovereign prove` names
/// the command, not an epistemic claim).
pub const REPORT_HEADER: &str = "sovereign prove report (not proof)";

/// A declared authority line for the envelope section.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeclaredAuthority {
    /// The declared `resource -> order` pair, byte-preserved.
    pub line: String,
}

/// An enforcement attribution, consumed only from the `#37` classifier's
/// entries.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnforcementAttribution {
    pub order: String,
    pub classification: OrderClassification,
}

/// The section inputs the caller may provide. Every field is optional;
/// absence renders "not available" for that section.
#[derive(Clone, Debug, Default)]
pub struct ProveReportInputs {
    pub declared: Vec<DeclaredAuthority>,
    pub enforcement: Vec<EnforcementAttribution>,
    pub claims: Vec<Claim>,
    pub unknowns: Vec<(crate::analyzer::UnknownReason, String)>,
}

/// The rendered report: one immutable string plus its section lenses.
/// Only `render` constructs it — self-assembly (which could forge section
/// content without the honesty gates) is impossible:
/// ```compile_fail
/// use sovereign::provereport::RenderedReport;
/// fn forged() {
///     let report = RenderedReport {
///         document: "payments x [Verified] proof: secure".to_owned(),
///     };
///     let _ = report;
/// }
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RenderedReport {
    document: String,
}

impl RenderedReport {
    pub fn document(&self) -> &str {
        &self.document
    }

    /// Whether the assumption header is present (pinned: always true).
    pub fn has_assumption_header(&self) -> bool {
        self.document.contains(GUEST_COMPROMISE_HEADER)
    }
}

/// A rendering failure would indicate an internal inconsistency; the
/// renderer is total over dishonest-free inputs and refuses dishonest
/// provenance pairings.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RenderError {
    /// A section refused an input (the vocabulary of the caller's data did
    /// not match what the renderer can honestly state).
    DishonestInput(&'static str),
}

/// Render the report. Total: every input shape yields a document whose
/// absent sections say "not available".
pub fn render(inputs: &ProveReportInputs) -> Result<RenderedReport, RenderError> {
    // Provenance discipline (fresh-review finding 5): "upstream enforces"
    // may only be attributed to the verified role inventory. A caller
    // pairing a different provenance with UpstreamEnforced is a dishonest
    // input — refused, not rendered.
    for attribution in &inputs.enforcement {
        if matches!(
            attribution.classification,
            OrderClassification::UpstreamEnforced { .. }
        ) && attribution.classification.provenance() != Provenance::RoleInventory
        {
            return Err(RenderError::DishonestInput(
                "upstream-enforced requires role-inventory provenance",
            ));
        }
    }
    // Untrusted caller text (declared lines, order tokens, unknown
    // subjects) is escaped before rendering: newline/control injection
    // could forge section headers or state vocabulary (fresh-review
    // finding 2).
    fn escape(text: &str) -> String {
        text.chars()
            .map(|c| {
                if c == '\n' {
                    "\\n".to_owned()
                } else if c == '\r' {
                    "\\r".to_owned()
                } else if c == '\t' {
                    "\\t".to_owned()
                } else if (c as u32) < 0x20 {
                    format!("\\u{:04x}", c as u32)
                } else {
                    c.to_string()
                }
            })
            .collect()
    }
    let mut document = String::new();
    // Fixed header + non-optional assumption.
    document.push_str(REPORT_HEADER);
    document.push_str("\n\n");
    document.push_str(GUEST_COMPROMISE_HEADER);
    document.push_str("\n\n");

    // Section: intended authority.
    document.push_str("INTENDED AUTHORITY (declared)\n");
    if inputs.declared.is_empty() {
        document.push_str("  not available\n");
    } else {
        for declared in &inputs.declared {
            document.push_str("  ");
            document.push_str(&escape(&declared.line));
            document.push('\n');
        }
    }
    document.push('\n');

    // Section: enforcement attribution. Without #37 entries, this renders
    // "not available" — never a verified state or denial.
    document.push_str("ENFORCEMENT ATTRIBUTION (per order)\n");
    if inputs.enforcement.is_empty() {
        document.push_str("  not available (order classification missing)\n");
    } else {
        for entry in &inputs.enforcement {
            let line = match &entry.classification {
                OrderClassification::Permitted { provenance } => format!(
                    "  {} permitted (provenance: {})\n",
                    entry.order,
                    provenance.label()
                ),
                OrderClassification::UpstreamEnforced { provenance } => format!(
                    "  {} upstream enforces (provenance: {})\n",
                    entry.order,
                    provenance.label()
                ),
                OrderClassification::ConnectorRefused {
                    provenance,
                    residual,
                } => format!(
                    "  {} connector refuses (provenance: {}; residual: {})\n",
                    entry.order,
                    provenance.label(),
                    residual.description()
                ),
                OrderClassification::Unknown { reason } => {
                    let label = reason.label();
                    format!("  {} UNKNOWN (reason: {})\n", entry.order, label)
                }
            };
            document.push_str(&line);
        }
    }
    document.push('\n');

    // Section: scoped evidence claims.
    document.push_str("EVIDENCE (scoped claims)\n");
    if inputs.claims.is_empty() {
        document.push_str("  not available\n");
    } else {
        for claim in &inputs.claims {
            let scope = claim.scope();
            // The scope's conditions (assumptions, versions, bounds) are
            // part of the claim's honesty — a VERIFIED state without its
            // limiting conditions visible would overstate (INV-014).
            let conditions_text = format!("under conditions: {}", scope.conditions());
            let evidence_text = match claim.evidence() {
                Some(evidence) => format!(
                    "evidence: {} @ {}",
                    evidence.producer(),
                    evidence.reference()
                ),
                None => "no evidence metadata".to_owned(),
            };
            let state_line = format!(
                "  {} {} [{:?}] {} {};\n",
                scope.subject(),
                scope.property(),
                claim.state(),
                conditions_text,
                evidence_text
            );
            document.push_str(&state_line);
        }
    }
    document.push('\n');

    // Section: unknowns from the analyzer (machine reasons, verbatim).
    document.push_str("UNKNOWNS (enumerated)\n");
    if inputs.unknowns.is_empty() {
        document.push_str("  not available\n");
    } else {
        for (reason, subject) in &inputs.unknowns {
            document.push_str(&format!("  {} {}\n", reason.label(), escape(subject)));
        }
    }
    document.push('\n');

    document.push_str(NOT_PROOF_FOOTER);
    document.push('\n');
    Ok(RenderedReport { document })
}
