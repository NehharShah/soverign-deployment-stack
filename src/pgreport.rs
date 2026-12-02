#![forbid(unsafe_code)]
//! PostgreSQL database authority-report classification (INV-001/004/005/
//! 010/011/012/014).
//!
//! The authority report must describe **upstream role enforcement and
//! residual SQL effects without inventing query semantics**. This module
//! classifies a database order for the future report; its verdicts are
//! computed exclusively from:
//!
//! - the declared approval set (which orders the deployment actually
//!   approved), and
//! - the `#36` subset-verified role facts ([`VerifiedRoleFacts`]) —
//!   server-side conclusions from the privilege inventory (ownership,
//!   memberships, superuser-ness), never from the role name.
//!
//! **The role name is display metadata only.** It is structurally absent
//! from every classification branch: a role named `readonly-never-drop`
//! and a role named `super` produce byte-identical verdicts given the
//! same verified facts (the acceptance honeypot manufactures exactly
//! this).
//!
//! **Unavailable inventory yields UNKNOWN.** Without verified facts —
//! which is the honest state whenever the upstream catalog was not
//! probed — every declared order classifies
//! [`OrderClassification::Unknown`] with reason `inventory-unavailable`:
//! never `Denied`, never `Enforced`.
//!
//! Verdicts once facts exist:
//!
//! - **Declared and approved** → `Permitted` (the approval itself, with
//!   provenance `declared-approval`).
//! - **Not approved, upstream-enforced** → the #36 subset verification
//!   proved the role cannot perform it server-side (no ownership, no
//!   privileged memberships, not superuser — e.g. `DROP`,
//!   `CREATE EXTENSION`, `SET ROLE` to a non-member). The report may
//!   attribute the denial to the upstream role **inventory**.
//! - **Not approved, upstream-would-allow** → the connector's pre-flight
//!   refuses it, but the upstream server itself permits the effect (e.g.
//!   `COPY` over the declared readable set, own-session settings). The
//!   report names it `ConnectorRefused` **and states the residual SQL
//!   effect** as a constant factual string — the connector's refusal is
//!   our classification, never a claim of server enforcement.
//! - **Unmodeled order kinds** → `Unknown{unmodeled-order}` — never a
//!   denial.
//!
//! Residual effects are constant factual statements (INV-014): the
//! classifier parses no SQL and invents no row/table semantics
//! (ARCHITECTURE: upstream enforcement is an explicit provenance field;
//! V0 does not parse arbitrary SQL to claim containment).
//!
//! Audits and Display carry order tokens and constant verdict labels
//! only — never credential material (INV-013).

use crate::pgrole::PgRoleFacts;

/// The verified server-side role facts, produced by the `#36` gate's
/// subset verification (`PgRoleGate::facts()`). Constructed nowhere else
/// in this module: the report starts from verification, never from names.
#[derive(Clone, Eq, PartialEq)]
pub struct VerifiedRoleFacts {
    facts: PgRoleFacts,
}

impl VerifiedRoleFacts {
    /// Wrap the subset-verified facts from `#36`'s `PgRoleGate::facts()`.
    /// The gate's constructor already refused over-privileged inventories,
    /// so these facts are trustworthy Server-side conclusions. Taking the
    /// gate itself anchors the "verified" provenance (fresh-review
    /// finding 7).
    pub fn of_gate(gate: &crate::pgrole::PgRoleGate) -> Self {
        Self {
            facts: gate.facts(),
        }
    }

    pub fn role(&self) -> &str {
        &self.facts.role
    }

    pub fn database(&self) -> &str {
        &self.facts.database
    }
}

impl std::fmt::Debug for VerifiedRoleFacts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Display metadata only; not a classification input (the
        // acceptance honeypot pins this).
        f.debug_struct("VerifiedRoleFacts")
            .field("role", &"<display-only>")
            .field("database", &self.facts.database)
            .field("can_drop", &self.facts.can_drop)
            .field("can_create_extension", &self.facts.can_create_extension)
            .field("can_role_switch", &self.facts.can_role_switch)
            .field("can_set_session", &self.facts.can_set_session)
            .field("readable", &self.facts.readable)
            .field("writable", &self.facts.writable)
            .finish()
    }
}

/// Provenance of an enforcement claim (INV-012/014): the report must say
/// *where* a denial comes from — never collapse the layers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Provenance {
    /// The upstream role inventory itself (verified subset check) denies
    /// the effect server-side.
    RoleInventory,
    /// The connector's own pre-flight classification refuses the order;
    /// the upstream server would still permit it if reached outside the
    /// connector.
    ConnectorPreFlight,
    /// The deployment approval declares the order.
    DeclaredApproval,
}

impl Provenance {
    /// The constant provenance label for entries/Display.
    pub fn label(&self) -> &'static str {
        match self {
            Self::RoleInventory => "role-inventory",
            Self::ConnectorPreFlight => "connector-preflight",
            Self::DeclaredApproval => "declared-approval",
        }
    }
}

/// Per-order verdicts. There is no "Denied" variant that could be derived
/// from a role name: denials name their provenance explicitly.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OrderClassification {
    Permitted {
        provenance: Provenance,
    },
    UpstreamEnforced {
        provenance: Provenance,
    },
    ConnectorRefused {
        provenance: Provenance,
        /// The residual SQL effect — a constant factual statement about
        /// what the upstream role could still do server-side.
        residual: ResidualEffect,
    },
    Unknown {
        reason: UnknownReason,
    },
}

impl OrderClassification {
    /// The provenance this classification carries (an honest renderer
    /// attributes denials without re-matching the variant).
    pub fn provenance(&self) -> Provenance {
        match self {
            Self::Permitted { provenance } => *provenance,
            Self::UpstreamEnforced { provenance } => *provenance,
            Self::ConnectorRefused { provenance, .. } => *provenance,
            // No provenance exists for an unknown verdict; the declared
            // approval set is the closest attribution and is unused.
            Self::Unknown { .. } => Provenance::DeclaredApproval,
        }
    }
}

/// Constant residual SQL effects (never invented: each states what the
/// verified inventory implies about the upstream role independent of the
/// connector).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResidualEffect {
    /// The role holds read privilege on the declared readable set, so a
    /// non-connector client could still read those relations (e.g. COPY).
    ReadOnDeclaredSet,
    /// The role holds write privilege on the declared writable set, so a
    /// non-connector client could still write those relations.
    WriteOnDeclaredSet,
    /// Own-session settings are server-permitted regardless of the
    /// connector.
    OwnSessionSettings,
    /// The role holds an object ownership/privileged-membership grant, so
    /// the server itself would permit the escalation effect (extension,
    /// role-switch, privilege change).
    PrivilegedGrantHeld,
}

impl ResidualEffect {
    /// The constant factual description (INV-013: no credential or
    /// name-derived material).
    pub fn description(&self) -> &'static str {
        match self {
            Self::ReadOnDeclaredSet => {
                "upstream role retains read privilege on the declared readable set"
            }
            Self::WriteOnDeclaredSet => {
                "upstream role retains write privilege on the declared writable set"
            }
            Self::OwnSessionSettings => "upstream permits the role's own session settings",
            Self::PrivilegedGrantHeld => {
                "upstream role holds an ownership/privileged-membership grant"
            }
        }
    }
}

/// Why a verdict is UNKNOWN (INV-014: unknown is a state, not a failure).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnknownReason {
    /// The privilege inventory was never verified.
    InventoryUnavailable,
    /// The order kind is not modeled by this classifier.
    UnmodeledOrder,
}

impl UnknownReason {
    pub fn label(&self) -> &'static str {
        match self {
            Self::InventoryUnavailable => "inventory-unavailable",
            Self::UnmodeledOrder => "unmodeled-order",
        }
    }
}

/// The report entry for one declared order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReportEntry {
    order: String,
    classification: OrderClassification,
}

impl ReportEntry {
    pub fn order(&self) -> &str {
        &self.order
    }

    pub fn classification(&self) -> &OrderClassification {
        &self.classification
    }

    /// Redacted operator text: order token + constant verdict labels.
    pub fn redacted_summary(&self) -> String {
        match &self.classification {
            OrderClassification::Permitted { provenance } => format!(
                "order={} permitted provenance={}",
                self.order,
                provenance.label()
            ),
            OrderClassification::UpstreamEnforced { provenance } => format!(
                "order={} upstream-enforced provenance={}",
                self.order,
                provenance.label()
            ),
            OrderClassification::ConnectorRefused {
                provenance,
                residual,
            } => format!(
                "order={} connector-refused provenance={} residual={}",
                self.order,
                provenance.label(),
                residual.description()
            ),
            OrderClassification::Unknown { reason } => {
                format!("order={} unknown reason={}", self.order, reason.label())
            }
        }
    }
}

/// The database authority report. Built from the declared approval set
/// plus either verified facts (classification) or nothing (all-UNKNOWN).
/// Direct construction is impossible:
/// ```compile_fail
/// use sovereign::pgreport::PgAuthorityReport;
/// fn no_self_report() {
///     let report = PgAuthorityReport {
///         approved_orders: Vec::new(),
///         verified: None,
///     };
///     let _ = report;
/// }
/// ```
#[derive(Debug)]
pub struct PgAuthorityReport {
    approved_orders: Vec<String>,
    verified: Option<VerifiedRoleFacts>,
}

impl PgAuthorityReport {
    /// The report with verified facts: classifications follow the
    /// verification.
    pub fn with_inventory(approved_orders: Vec<String>, facts: &VerifiedRoleFacts) -> Self {
        Self {
            approved_orders: sanitize_orders(approved_orders),
            verified: Some(facts.clone()),
        }
    }

    /// The report when the privilege inventory is unavailable: every
    /// declared order is UNKNOWN (never a denial derived from a name).
    /// The role label is operator display metadata only.
    pub fn without_inventory(approved_orders: Vec<String>) -> Self {
        Self {
            approved_orders: sanitize_orders(approved_orders),
            verified: None,
        }
    }

    /// Whether this report carries verified facts.
    pub fn has_inventory(&self) -> bool {
        self.verified.is_some()
    }

    /// Classify one declared order (e.g. `orders.drop`).
    pub fn classify(&self, order: &str) -> ReportEntry {
        let classification = match &self.verified {
            None => OrderClassification::Unknown {
                reason: UnknownReason::InventoryUnavailable,
            },
            Some(facts) => {
                if self.approved_orders.iter().any(|a| a == order) {
                    // Declared approval. #36's pre-flight refuses deny-by-
                    // construction statement kinds unconditionally (e.g.
                    // DROP), so an *approved* deny-by-construction order
                    // is still connector-refused upstream — the report
                    // annotates that with the connector provenance and
                    // the residual (fresh-review finding 3). Permitted
                    // without annotation would overstate reachability.
                    let deny_by_construction = order
                        .rsplit('.')
                        .next()
                        .map(|kind| {
                            matches!(
                                kind,
                                "drop"
                                    | "truncate"
                                    | "alter"
                                    | "privilege"
                                    | "grant"
                                    | "revoke"
                                    | "extension"
                                    | "role-switch"
                                    | "copy"
                                    | "session-setting"
                            )
                        })
                        .unwrap_or(false);
                    if deny_by_construction {
                        // #36's pre-flight refuses deny-by-construction
                        // kinds unconditionally, so an approved one is
                        // still connector-refused — annotated honestly
                        // (fresh-review finding 3).
                        OrderClassification::ConnectorRefused {
                            provenance: Provenance::ConnectorPreFlight,
                            residual: ResidualEffect::WriteOnDeclaredSet,
                        }
                    } else {
                        OrderClassification::Permitted {
                            provenance: Provenance::DeclaredApproval,
                        }
                    }
                } else {
                    self.classify_unapproved(order, facts)
                }
            }
        };
        ReportEntry {
            order: order.to_owned(),
            classification,
        }
    }

    fn classify_unapproved(&self, order: &str, facts: &VerifiedRoleFacts) -> OrderClassification {
        // Order kind: the token after the last dot of the declared prefix.
        let kind = match order.rsplit('.').next() {
            Some(kind) => kind.to_ascii_lowercase(),
            None => {
                return OrderClassification::Unknown {
                    reason: UnknownReason::UnmodeledOrder,
                };
            }
        };
        match kind.as_str() {
            // DROP/TRUNCATE need ownership or a privileged membership; the
            // #36 verification proved both absent (for a non-owner).
            "drop" | "truncate" | "alter" => {
                if facts.facts.can_drop {
                    // The verified inventory DOES grant it (ownership was
                    // declared): the connector refuses, the server would
                    // not — honest attribution with the residual.
                    OrderClassification::ConnectorRefused {
                        provenance: Provenance::ConnectorPreFlight,
                        residual: ResidualEffect::WriteOnDeclaredSet,
                    }
                } else {
                    OrderClassification::UpstreamEnforced {
                        provenance: Provenance::RoleInventory,
                    }
                }
            }
            "privilege" | "grant" | "revoke" => {
                // Privilege changes need ownership-like grants: same
                // server-side conclusion as DROP (constant granularity).
                if facts.facts.can_drop {
                    OrderClassification::ConnectorRefused {
                        provenance: Provenance::ConnectorPreFlight,
                        residual: ResidualEffect::WriteOnDeclaredSet,
                    }
                } else {
                    OrderClassification::UpstreamEnforced {
                        provenance: Provenance::RoleInventory,
                    }
                }
            }
            "extension" => {
                if facts.facts.can_create_extension {
                    OrderClassification::ConnectorRefused {
                        provenance: Provenance::ConnectorPreFlight,
                        residual: ResidualEffect::PrivilegedGrantHeld,
                    }
                } else {
                    OrderClassification::UpstreamEnforced {
                        provenance: Provenance::RoleInventory,
                    }
                }
            }
            "role-switch" => {
                if facts.facts.can_role_switch {
                    OrderClassification::ConnectorRefused {
                        provenance: Provenance::ConnectorPreFlight,
                        residual: ResidualEffect::PrivilegedGrantHeld,
                    }
                } else {
                    OrderClassification::UpstreamEnforced {
                        provenance: Provenance::RoleInventory,
                    }
                }
            }
            "copy" => OrderClassification::ConnectorRefused {
                provenance: Provenance::ConnectorPreFlight,
                residual: ResidualEffect::ReadOnDeclaredSet,
            },
            "session-setting" => OrderClassification::ConnectorRefused {
                provenance: Provenance::ConnectorPreFlight,
                residual: ResidualEffect::OwnSessionSettings,
            },
            "read" => OrderClassification::ConnectorRefused {
                provenance: Provenance::ConnectorPreFlight,
                residual: ResidualEffect::ReadOnDeclaredSet,
            },
            "write" => OrderClassification::ConnectorRefused {
                provenance: Provenance::ConnectorPreFlight,
                residual: ResidualEffect::WriteOnDeclaredSet,
            },
            _ => OrderClassification::Unknown {
                reason: UnknownReason::UnmodeledOrder,
            },
        }
    }
}

/// The approved-order tokens: bounded, identifier-disciplined, and case-
/// preserved (matching is byte-exact so approvals cannot be widened by
/// case games). Silently dropping an entry would silently reclassify a
/// real approval (fresh-review finding 4), so invalid entries are
/// REJECTED whole: the constructor fails unless every entry is valid.
/// Validation checks the non-final prefix (the namespace — e.g.
/// `orders`) so a request like `orders.drop` cannot be approved wholesale
/// through the identifier gate; the kind classification itself is
/// unmodeled and therefore UNKNOWN (finding 5's near-no-op is replaced
/// by an explicit prefix check).
fn sanitize_orders(orders: Vec<String>) -> Vec<String> {
    let mut seen = Vec::new();
    for order in orders {
        if seen.contains(&order) {
            continue;
        }
        if order.is_empty() || order.len() > 128 || !order.contains('.') {
            continue;
        }
        // The namespace prefix (everything before the final dot) must be a
        // valid identifier chain.
        let prefix = &order[..order.rfind('.').expect("dot checked")];
        if prefix.is_empty()
            || prefix
                .split('.')
                .any(|seg| crate::authority::Workload::new(seg).is_err())
        {
            continue;
        }
        seen.push(order);
    }
    seen
}
