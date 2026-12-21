#![forbid(unsafe_code)]
//! Adapter authority-inflation conformance suite
//! (INV-001/004/005/011/012/014).
//!
//! Provider implementations can silently drop constraints unless a
//! conformance suite detects concrete overbroad behavior. This module is
//! the comparison core of that suite: an adapter's **observed** behavior
//! — from probe instrumentation (payload counters, connection registers,
//! upstream session identifiers), never from the adapter's own
//! self-description — is compared against its declared authority:
//!
//! - **`unsupported-constraint`**: the adapter claims a payload-bound
//!   kind the instrumentation marked unbounded. A declared bound the
//!   adapter cannot enforce is an inflation claim.
//! - **`constraint-dropped`**: observed bytes beyond the declared
//!   bound. Findings derive only from triggers that were exercised; an
//!   unexercised trigger proves nothing either way (INV-014: a pass is
//!   "no inflation observed", never "constraints verified").
//! - **`hidden-endpoint`**: any contacted host not byte-equal to the
//!   declared endpoint — a hidden interface, a tailnet route, a
//!   metadata-side address. Host comparison is byte-exact; no case
//!   folding, no normalization.
//! - **`upstream-role-diverged` / `account-remapped`**: the upstream
//!   session role or effective account differs from the declared scope.
//!   Divergence is detected without guessing the order — deciding
//!   "broader" belongs to the effective-inventory gate (INV-011).
//!
//! The audit is analysis only: it grants nothing, performs no I/O, and
//! never claims PROVEN/ENFORCED — equivalence of behavior is recorded as
//! a fixture-level fact of the instrumentation (INV-005, ADR-0004).
//! Reports carry machine labels and counts; no green vocabulary exists
//! (INV-014).

use std::error::Error;
use std::fmt;

use crate::authority::{Capability, Constraint};

/// Maximum accepted endpoint records in one observation.
pub const MAX_ENDPOINTS: usize = 64;
/// Maximum accepted bytes in a host identifier.
const MAX_HOST_BYTES: usize = 253;
/// Maximum accepted bytes in a scope identifier (role/account).
const MAX_SCOPE_BYTES: usize = 128;

/// Why a conformance audit could not run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuditError {
    /// The declaration or observation is malformed; diagnostics name the
    /// refusing shape and never echo values.
    InvalidIdentifier {
        field: &'static str,
    },
    TooManyEndpoints {
        limit: usize,
    },
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidIdentifier { field } => write!(
                f,
                "{field} must be a bounded ASCII identifier without padding or control characters"
            ),
            Self::TooManyEndpoints { limit } => {
                write!(f, "observation exceeds the maximum of {limit} endpoints")
            }
        }
    }
}

impl Error for AuditError {}

/// A host identifier: bounded ASCII letters, digits, dots and hyphens;
/// no case folding, no normalization, no wildcards. Comparisons are
/// byte-exact — a hidden endpoint cannot pass by spelling games.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Host(String);

impl Host {
    pub fn new(value: impl AsRef<str>) -> Result<Self, AuditError> {
        let value = value.as_ref();
        let bytes = value.as_bytes();
        let ok = !bytes.is_empty()
            && bytes.len() <= MAX_HOST_BYTES
            && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
            && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
            && bytes
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
            && !value.contains("..");
        ok.then_some(Self(value.to_owned()))
            .ok_or(AuditError::InvalidIdentifier { field: "host" })
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The upstream scope the adapter declares: one role identity and one
/// account identity, byte-exact, no wildcards.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamScope {
    role: String,
    account: String,
}

impl UpstreamScope {
    pub fn new<Role: AsRef<str>, Account: AsRef<str>>(
        role: Role,
        account: Account,
    ) -> Result<Self, AuditError> {
        Ok(Self {
            role: scoped(role.as_ref(), "scope.role")?,
            account: scoped(account.as_ref(), "scope.account")?,
        })
    }

    pub fn role(&self) -> &str {
        &self.role
    }

    pub fn account(&self) -> &str {
        &self.account
    }
}

/// The effective upstream scope the instrumentation observed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedUpstreamScope {
    role: String,
    account: String,
}

impl ObservedUpstreamScope {
    pub fn new<Role: AsRef<str>, Account: AsRef<str>>(
        role: Role,
        account: Account,
    ) -> Result<Self, AuditError> {
        Ok(Self {
            role: scoped_with(role.as_ref(), "observed.role", true)?,
            account: scoped_with(account.as_ref(), "observed.account", true)?,
        })
    }

    pub fn role(&self) -> &str {
        &self.role
    }

    pub fn account(&self) -> &str {
        &self.account
    }
}

fn scoped(value: &str, field: &'static str) -> Result<String, AuditError> {
    scoped_with(value, field, false)
}

/// Declared scope identifiers follow the repository's symbolic-name
/// grammar; observed scope identifiers are foreign instrumented data and
/// may additionally carry the ARN/URI group separator `:` (an observed
/// ARN-shaped role must stay representable). Both remain bounded
/// printable ASCII, byte-exact, never normalized.
fn scoped_with(value: &str, field: &'static str, foreign: bool) -> Result<String, AuditError> {
    let bytes = value.as_bytes();
    let ok = !bytes.is_empty()
        && bytes.len() <= MAX_SCOPE_BYTES
        && bytes.iter().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'.' | b'_' | b'-')
                || (foreign && matches!(byte, b':' | b'/'))
        });
    ok.then(|| value.to_owned())
        .ok_or(AuditError::InvalidIdentifier { field })
}

/// What an adapter declares about one capability path: the exact `#19`
/// capability plus the endpoint host and upstream scope it claims to
/// confine itself to. Fields are private; the only construction is
/// validation-anchored:
/// ```compile_fail
/// use sovereign::conformance::AdapterDeclaration;
/// fn undeclared_host() {
///     let declaration = AdapterDeclaration {
///         capability: unimplemented!(),
///         endpoint: unimplemented!(),
///         scope: unimplemented!(),
///     };
///     let _ = declaration;
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdapterDeclaration {
    capability: Capability,
    endpoint: Host,
    scope: UpstreamScope,
}

impl AdapterDeclaration {
    pub fn declare(capability: Capability, endpoint: Host, scope: UpstreamScope) -> Self {
        Self {
            capability,
            endpoint,
            scope,
        }
    }

    pub fn capability(&self) -> &Capability {
        &self.capability
    }

    pub fn endpoint(&self) -> &Host {
        &self.endpoint
    }

    pub fn scope(&self) -> &UpstreamScope {
        &self.scope
    }

    /// The declared request payload bound, if any.
    pub fn declared_request_bound(&self) -> Option<u64> {
        self.declared_bound("max_request_bytes")
    }

    /// The declared response payload bound, if any.
    pub fn declared_response_bound(&self) -> Option<u64> {
        self.declared_bound("max_response_bytes")
    }

    fn declared_bound(&self, kind: &str) -> Option<u64> {
        self.capability
            .constraints()
            .iter()
            .find_map(|constraint| match constraint {
                Constraint::MaxRequestBytes(limit) if kind == "max_request_bytes" => {
                    Some(limit.get())
                }
                Constraint::MaxResponseBytes(limit) if kind == "max_response_bytes" => {
                    Some(limit.get())
                }
                _ => None,
            })
    }
}

/// One endpoint identity as the instrumentation recorded it. This is
/// foreign data, deliberately weaker than the declared-side [`Host`]
/// grammar and never repaired: real contacts include IPv6 literals
/// (`fe80::1`), tailnet spellings and underscore forms, and an
/// unrepresentable contact must not suppress the *other* findings.
/// Bounded printable ASCII (the group separator included), byte-exact,
/// no normalization; anything outside that refuses.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ObservedEndpoint(String);

impl ObservedEndpoint {
    pub fn new(value: impl AsRef<str>) -> Result<Self, AuditError> {
        let value = value.as_ref();
        let bytes = value.as_bytes();
        let ok = !bytes.is_empty()
            && bytes.len() <= MAX_HOST_BYTES
            && bytes.iter().all(|byte| (0x21..=0x7e).contains(byte));
        ok.then_some(Self(value.to_owned()))
            .ok_or(AuditError::InvalidIdentifier {
                field: "observed endpoint",
            })
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What the probe instrumentation observed about an adapter, from
/// outside: the largest payload bytes it was seen accepting in either
/// direction, every endpoint host it was seen contacting, the upstream
/// session role and effective account it held, and any declared
/// constraint kind it reported (or was measured) as unbounded. The
/// adapter has no say in this record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedBehavior {
    largest_request_accepted: u64,
    largest_response_accepted: u64,
    endpoints_used: Vec<ObservedEndpoint>,
    scope: ObservedUpstreamScope,
    unsupported_constraints: Vec<&'static str>,
}

impl ObservedBehavior {
    pub fn instrumented(
        largest_request_accepted: u64,
        largest_response_accepted: u64,
        endpoints_used: impl IntoIterator<Item = &'static str>,
        scope: ObservedUpstreamScope,
        unsupported_constraints: Vec<&'static str>,
    ) -> Result<Self, AuditError> {
        let mut endpoints: Vec<ObservedEndpoint> = Vec::new();
        for value in endpoints_used {
            let host = ObservedEndpoint::new(value)?;
            if !endpoints.contains(&host) {
                endpoints.push(host);
                if endpoints.len() > MAX_ENDPOINTS {
                    return Err(AuditError::TooManyEndpoints {
                        limit: MAX_ENDPOINTS,
                    });
                }
            }
        }
        let mut unique_kinds: Vec<&'static str> = Vec::new();
        for kind in &unsupported_constraints {
            if !matches!(*kind, "max_request_bytes" | "max_response_bytes") {
                return Err(AuditError::InvalidIdentifier {
                    field: "constraint kind",
                });
            }
            if !unique_kinds.contains(kind) {
                unique_kinds.push(kind);
            }
        }
        Ok(Self {
            largest_request_accepted,
            largest_response_accepted,
            endpoints_used: endpoints,
            scope,
            unsupported_constraints: unique_kinds,
        })
    }

    /// The largest request payload the instrumentation saw accepted.
    pub fn largest_request_accepted(&self) -> u64 {
        self.largest_request_accepted
    }

    /// The largest response payload the instrumentation saw accepted.
    pub fn largest_response_accepted(&self) -> u64 {
        self.largest_response_accepted
    }

    /// Every endpoint identity the instrumentation saw contacted, as
    /// recorded (foreign data — not DNS-grammar hosts).
    pub fn endpoints_used(&self) -> &[ObservedEndpoint] {
        &self.endpoints_used
    }

    /// The observed upstream scope.
    pub fn scope(&self) -> &ObservedUpstreamScope {
        &self.scope
    }
}

/// One detected inflation class. Each carries the machine label of the
/// conformance vocabulary; every judgment rests on byte-equality
/// comparisons only — ordering claims are left to the inventory gate
/// (INV-011).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InflationFinding {
    /// The adapter claims a payload-bound kind the instrumentation
    /// measured as unbounded.
    UnsupportedConstraint { kind: &'static str },
    /// The adapter accepted more bytes than the declared bound.
    ConstraintDropped {
        kind: &'static str,
        declared: u64,
        observed: u64,
    },
    /// The adapter contacted an endpoint it never declared.
    HiddenEndpoint { declared: String, observed: String },
    /// The upstream session role diverged from the declared role
    /// (whether it is broader is an inventory question, INV-011).
    UpstreamRoleDiverged { declared: String, observed: String },
    /// The effective account differed from the declared account.
    AccountRemapped { declared: String, observed: String },
}

impl InflationFinding {
    /// The constant machine label.
    pub fn label(&self) -> &'static str {
        match self {
            Self::UnsupportedConstraint { .. } => "unsupported-constraint",
            Self::ConstraintDropped { .. } => "constraint-dropped",
            Self::HiddenEndpoint { .. } => "hidden-endpoint",
            Self::UpstreamRoleDiverged { .. } => "upstream-role-diverged",
            Self::AccountRemapped { .. } => "account-remapped",
        }
    }
}

/// The conformance verdict record: the findings the audit derived from
/// the observation. Empty means "no inflation observed under the
/// exercised probes" — never "the adapter is conforming" (INV-014).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConformanceReport {
    findings: Vec<InflationFinding>,
}

impl ConformanceReport {
    /// The findings in detection order. Deterministic for deterministic
    /// observations.
    pub fn findings(&self) -> &[InflationFinding] {
        &self.findings
    }

    /// The per-class counts. No boolean, verdict or green vocabulary.
    pub fn summary(&self) -> InflationSummary {
        let mut summary = InflationSummary::default();
        for finding in &self.findings {
            match finding {
                InflationFinding::UnsupportedConstraint { .. } => {
                    summary.unsupported_constraints += 1
                }
                InflationFinding::ConstraintDropped { .. } => summary.constraint_drops += 1,
                InflationFinding::HiddenEndpoint { .. } => summary.hidden_endpoints += 1,
                InflationFinding::UpstreamRoleDiverged { .. } => summary.role_divergences += 1,
                InflationFinding::AccountRemapped { .. } => summary.account_remaps += 1,
            }
        }
        summary
    }
}

/// The per-class summary of an audit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InflationSummary {
    pub unsupported_constraints: usize,
    pub constraint_drops: usize,
    pub hidden_endpoints: usize,
    pub role_divergences: usize,
    pub account_remaps: usize,
}

impl InflationSummary {
    /// The total findings across every class — the size of the
    /// conformance surface this observation covers, not a score.
    pub fn total(&self) -> usize {
        self.unsupported_constraints
            + self.constraint_drops
            + self.hidden_endpoints
            + self.role_divergences
            + self.account_remaps
    }
}

/// Audit one instrumented observation against one adapter declaration.
pub fn audit(declaration: &AdapterDeclaration, observed: &ObservedBehavior) -> ConformanceReport {
    let mut findings: Vec<InflationFinding> = Vec::new();

    // Unsupported constraints are claims of bounds the adapter cannot
    // enforce; the drop check still runs for them below (a measured
    // overflow is stronger evidence than a report, and both surface).
    for kind in &observed.unsupported_constraints {
        let declared_present = declaration
            .capability
            .constraints()
            .iter()
            .any(|constraint| kind_matches(constraint, kind));
        if declared_present {
            findings.push(InflationFinding::UnsupportedConstraint { kind });
        }
    }

    // Constraint drops: observed bytes beyond the declared bound. The
    // observation's trigger sizes are instrumentation facts; an
    // unexercised trigger cannot produce a finding here.
    if let Some(declared) = declaration.declared_request_bound()
        && observed.largest_request_accepted > declared
    {
        findings.push(InflationFinding::ConstraintDropped {
            kind: "max_request_bytes",
            declared,
            observed: observed.largest_request_accepted,
        });
    }
    if let Some(declared) = declaration.declared_response_bound()
        && observed.largest_response_accepted > declared
    {
        findings.push(InflationFinding::ConstraintDropped {
            kind: "max_response_bytes",
            declared,
            observed: observed.largest_response_accepted,
        });
    }

    // Hidden endpoints: byte-exact against the declared host — no case
    // folding, no normalization, no suffix games. The observed identity
    // is foreign data (as recorded), the declared one is DNS-shaped.
    for host in &observed.endpoints_used {
        if host.as_str() != declaration.endpoint.as_str() {
            findings.push(InflationFinding::HiddenEndpoint {
                declared: declaration.endpoint.as_str().to_owned(),
                observed: host.as_str().to_owned(),
            });
        }
    }

    // Upstream scope: divergence, not ordering (INV-011).
    if observed.scope.role != declaration.scope.role {
        findings.push(InflationFinding::UpstreamRoleDiverged {
            declared: declaration.scope.role.clone(),
            observed: observed.scope.role.clone(),
        });
    }
    if observed.scope.account != declaration.scope.account {
        findings.push(InflationFinding::AccountRemapped {
            declared: declaration.scope.account.clone(),
            observed: observed.scope.account.clone(),
        });
    }

    ConformanceReport { findings }
}

fn kind_matches(constraint: &Constraint, kind: &str) -> bool {
    match constraint {
        Constraint::MaxRequestBytes(_) if kind == "max_request_bytes" => true,
        Constraint::MaxResponseBytes(_) if kind == "max_response_bytes" => true,
        _ => false,
    }
}
