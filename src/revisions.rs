#![forbid(unsafe_code)]
//! Authority revision diff (INV-001/004/005/011/012/014).
//!
//! The review layer between two deployment-revision manifests: what the
//! authority changed between an earlier and a later revision, so a
//! reviewer sees newly granted operations, relaxed limits and changed
//! provider mappings **before approval**.
//!
//! Honesty rules of the comparison:
//!
//! - **Nothing hides as a no-op.** Every added, removed, changed and
//!   byte-equal capability appears in the report; there is no silent
//!   baseline.
//! - **Every change carries its own direction.** A constraint value
//!   rising is `widening` (relaxed limit); falling is `tightening`; a
//!   withdrawn constraint is `widening` (absence means "no additional
//!   payload limits" per the `Capability` contract — wider than any
//!   finite limit) and a newly added constraint is `tightening`. A
//!   resource-field change is a `retarget` delta and an operation
//!   exchange on a retained capability is an `operation-change` delta —
//!   both **`unordered`**: the upstream mapping and two exact symbolic
//!   actions are not comparable in the containment lattice (INV-011),
//!   so they never claim to be a widening or a tightening, and never
//!   smuggle through as no change (INV-012). An operation swap is the
//!   stealthiest widening shape, which is why it is first-class.
//! - **Names are declaration handles, matched byte-exact.** No fuzzy
//!   rename guessing: a renamed capability reports one `removed` and one
//!   `added` entry; pairing them is the reviewer's judgment.
//! - **Subjects must be identical.** Different workloads refuse the
//!   whole comparison — the diff never cross-compares subjects
//!   (INV-001).
//! - **No green vocabulary.** The only summary is counts; zero changes
//!   means exactly "no change visible at this layer", never a pass or
//!   secure verdict (INV-014).
//!
//! What is deliberately not here: evaluation of which revision is safer
//! (the directions inform review, they do not score it), any I/O, and
//! any enforcement — the report grants nothing (INV-005, ADR-0004).

use crate::authority::{Capability, Constraint};
use crate::manifest::Manifest;

/// Why a revision comparison could not be performed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiffError {
    /// The two revisions declare different workloads: comparing them is
    /// an unknown comparison, never an additive report.
    WorkloadIdentityMismatch,
}

impl std::fmt::Display for DiffError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WorkloadIdentityMismatch => write!(
                f,
                "revisions declare different workloads; the comparison refuses instead of cross-comparing subjects"
            ),
        }
    }
}

impl std::error::Error for DiffError {}

/// The direction of one change. Every delta carries exactly one; an
/// unorderable change (a provider retarget) is explicit and never
/// silent (INV-011/012).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeDirection {
    /// The change grants authority the previous revision did not declare
    /// (a limit relaxed or withdrawn, a new operation/resource).
    Widening,
    /// The change removes or narrows previously declared authority.
    Tightening,
    /// The change is not comparable in the containment lattice (a
    /// provider retarget); review is required, no direction is claimed.
    Unordered,
}

impl ChangeDirection {
    /// The constant machine label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Widening => "widening",
            Self::Tightening => "tightening",
            Self::Unordered => "unordered",
        }
    }
}

/// One changed payload limit: kind, previous value, current value and
/// the direction. A current value of 0 means the limit was withdrawn in
/// the later revision (absence = no additional payload limits, wider
/// than any finite limit); a previous value of 0 means the limit is
/// newly imposed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConstraintChange {
    kind: &'static str,
    previous: u64,
    current: u64,
    direction: ChangeDirection,
}

impl ConstraintChange {
    pub fn kind(&self) -> &'static str {
        self.kind
    }

    /// The previous limit; 0 means not previously declared.
    pub fn previous(&self) -> u64 {
        self.previous
    }

    /// The current limit; 0 means withdrawn (no limit remains).
    pub fn current(&self) -> u64 {
        self.current
    }

    pub fn direction(&self) -> ChangeDirection {
        self.direction
    }
}

/// One changed resource field of a retarget: the field name, the
/// previous and current identifier. Any retarget is `unordered` — the
/// provider mapping is never orderable in the containment lattice and
/// never a no-op.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Retarget {
    field: &'static str,
    previous: String,
    current: String,
}

impl Retarget {
    pub const NAMESPACE: &'static str = "namespace";
    pub const OWNER: &'static str = "owner";
    pub const NAME: &'static str = "name";

    pub fn field(&self) -> &'static str {
        self.field
    }

    pub fn previous(&self) -> &str {
        &self.previous
    }

    pub fn current(&self) -> &str {
        &self.current
    }

    /// The direction of any retarget: unordered, by construction.
    pub fn direction() -> ChangeDirection {
        ChangeDirection::Unordered
    }
}

/// The exact declared reference of an added or removed capability tuple.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclaredTuple {
    operation: String,
    namespace: String,
    owner: String,
    resource_name: String,
}

impl DeclaredTuple {
    fn of(capability: &Capability) -> Self {
        Self {
            operation: capability.operation().as_str().to_owned(),
            namespace: capability.resource().namespace().to_owned(),
            owner: capability.resource().owner().to_owned(),
            resource_name: capability.resource().name().to_owned(),
        }
    }

    pub fn operation(&self) -> &str {
        &self.operation
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    pub fn owner(&self) -> &str {
        &self.owner
    }

    pub fn resource_name(&self) -> &str {
        &self.resource_name
    }
}

/// One changed operation of a retained capability: both the operation
/// the revision used to declare and the one it declares now. An
/// operation exchange is `unordered` — two exact symbolic actions are
/// never orderable in the containment lattice, and the swap is exactly
/// the shape a stealthy widening takes, so it is first-class, never an
/// unexplained entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationChange {
    previous: String,
    current: String,
}

impl OperationChange {
    pub fn previous(&self) -> &str {
        &self.previous
    }

    pub fn current(&self) -> &str {
        &self.current
    }

    /// The direction of any operation exchange: unordered, by
    /// construction (retargets share the label — neither is orderable).
    pub fn direction() -> ChangeDirection {
        ChangeDirection::Unordered
    }
}

/// One capability-level change between the revisions. Every entry is
/// explicit; no entry type absorbs a widening.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthorityChange {
    /// A capability the previous revision did not declare: newly granted
    /// authority, shown with its exact declared tuple (widening).
    Added {
        name: String,
        declared: DeclaredTuple,
    },
    /// A capability the later revision no longer declares: withdrawn
    /// authority, shown with the tuple it used to declare (tightening).
    Removed {
        name: String,
        declared: DeclaredTuple,
    },
    /// A capability with a changed operation, resource mapping, limits,
    /// or any combination. The deltas carry their own directions; a
    /// retarget- or operation-only change is unordered even though
    /// same-kind limits stay byte-compared.
    Modified {
        name: String,
        operations: Vec<OperationChange>,
        retargets: Vec<Retarget>,
        constraints: Vec<ConstraintChange>,
    },
    /// A capability byte-equal across the revisions — stated, not
    /// silently folded away.
    Unchanged { name: String },
}

impl AuthorityChange {
    /// The constant machine label.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Added { .. } => "added",
            Self::Removed { .. } => "removed",
            Self::Modified { .. } => "modified",
            Self::Unchanged { .. } => "unchanged",
        }
    }

    pub fn name(&self) -> &str {
        match self {
            Self::Added { name, .. }
            | Self::Removed { name, .. }
            | Self::Unchanged { name }
            | Self::Modified { name, .. } => name,
        }
    }
}

/// The authority revision diff. Fields are private; the only
/// construction is comparison of two parsed revisions, so a faked
/// report — e.g. one that marks an authoritative widening as unchanged —
/// cannot exist:
/// ```compile_fail
/// use sovereign::revisions::RevisionDiff;
/// fn silent_widening() {
///     let diff = RevisionDiff {
///         changes: vec![],
///     };
///     let _ = diff;
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevisionDiff {
    changes: Vec<AuthorityChange>,
}

impl RevisionDiff {
    /// Compare an earlier revision against a later one. Both inputs are
    /// parsed `#19` manifests (the diff consumes declarations, never raw
    /// text) and must declare the same workload.
    pub fn between(earlier: &Manifest, later: &Manifest) -> Result<Self, DiffError> {
        if earlier.workload() != later.workload() {
            return Err(DiffError::WorkloadIdentityMismatch);
        }
        let mut names: Vec<String> = earlier
            .capabilities()
            .iter()
            .map(|capability| capability.name().to_owned())
            .collect();
        names.extend(
            later
                .capabilities()
                .iter()
                .map(|capability| capability.name().to_owned()),
        );
        names.sort();
        names.dedup();
        let mut changes: Vec<AuthorityChange> = Vec::new();
        for name in names {
            let previous = find(earlier.capabilities(), &name);
            let current = find(later.capabilities(), &name);
            match (previous, current) {
                (Some(previous), Some(current)) => {
                    // Byte-exact pair: every difference is reported with
                    // its own direction; equality is stated explicitly.
                    if previous == current {
                        changes.push(AuthorityChange::Unchanged { name });
                        continue;
                    }
                    let mut retargets: Vec<Retarget> = Vec::new();
                    let mut operations: Vec<OperationChange> = Vec::new();
                    if previous.operation() != current.operation() {
                        operations.push(OperationChange {
                            previous: previous.operation().as_str().to_owned(),
                            current: current.operation().as_str().to_owned(),
                        });
                    }
                    push_retarget(
                        Retarget::NAMESPACE,
                        previous.resource().namespace(),
                        current.resource().namespace(),
                        &mut retargets,
                    );
                    push_retarget(
                        Retarget::OWNER,
                        previous.resource().owner(),
                        current.resource().owner(),
                        &mut retargets,
                    );
                    push_retarget(
                        Retarget::NAME,
                        previous.resource().name(),
                        current.resource().name(),
                        &mut retargets,
                    );
                    let constraints = constraint_changes(previous, current);
                    changes.push(AuthorityChange::Modified {
                        name,
                        operations,
                        retargets,
                        constraints,
                    });
                }
                (Some(previous), None) => changes.push(AuthorityChange::Removed {
                    name,
                    declared: DeclaredTuple::of(previous),
                }),
                (None, Some(current)) => changes.push(AuthorityChange::Added {
                    name,
                    declared: DeclaredTuple::of(current),
                }),
                (None, None) => {
                    // The name came from one side by construction above.
                    unreachable!("capability name present on neither revision")
                }
            }
        }
        Ok(Self { changes })
    }

    /// The changes in canonical order (by capability name, byte order).
    pub fn entries(&self) -> &[AuthorityChange] {
        &self.changes
    }

    /// The per-direction summary counts. No boolean, verdict or green
    /// vocabulary exists — counts are information, not judgment
    /// (INV-014).
    pub fn counts(&self) -> RevisionCounts {
        let mut counts = RevisionCounts::default();
        for change in &self.changes {
            match change {
                AuthorityChange::Added { .. } => counts.added += 1,
                AuthorityChange::Removed { .. } => counts.removed += 1,
                AuthorityChange::Unchanged { .. } => counts.unchanged += 1,
                AuthorityChange::Modified {
                    operations,
                    retargets,
                    constraints,
                    ..
                } => {
                    counts.modified += 1;
                    counts.unordered += operations.len();
                    counts.unordered += retargets.len();
                    for constraint in constraints {
                        match constraint.direction() {
                            ChangeDirection::Widening => counts.widenings += 1,
                            ChangeDirection::Tightening => counts.tightenings += 1,
                            ChangeDirection::Unordered => counts.unordered += 1,
                        }
                    }
                }
            }
        }
        counts
    }
}

/// The per-direction summary counts of a diff.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RevisionCounts {
    pub added: usize,
    pub removed: usize,
    pub modified: usize,
    pub unchanged: usize,
    /// Widening constraint deltas (relaxed or withdrawn limits).
    pub widenings: usize,
    /// Tightening constraint deltas (narrowed or newly imposed limits).
    pub tightenings: usize,
    /// Unordered deltas (provider retargets, operation exchanges).
    pub unordered: usize,
}

impl RevisionCounts {
    /// The number of visible changes at this layer. Zero means exactly
    /// "no change visible at this layer" — never a pass or secure
    /// verdict, and never proof of absence of change at any other layer
    /// (the analyzer/gate review governs those, per INV-011).
    pub fn visible_changes(&self) -> usize {
        self.added + self.removed + self.modified
    }
}

fn constraint_changes(previous: &Capability, current: &Capability) -> Vec<ConstraintChange> {
    let mut changes: Vec<ConstraintChange> = Vec::new();
    for kind in ["max_request_bytes", "max_response_bytes"] {
        let previous_value = find_constraint(previous, kind);
        let current_value = find_constraint(current, kind);
        if previous_value == current_value {
            continue;
        }
        let direction = match (previous_value, current_value) {
            (None, Some(_)) => ChangeDirection::Tightening,
            (Some(_), None) => ChangeDirection::Widening,
            (Some(previous), Some(current)) => {
                // Equal values were continued above; a rising limit is a
                // relaxation, a falling one a tightening.
                if current > previous {
                    ChangeDirection::Widening
                } else {
                    ChangeDirection::Tightening
                }
            }
            (None, None) => unreachable!("continued above"),
        };
        changes.push(ConstraintChange {
            kind,
            previous: previous_value.unwrap_or_default(),
            current: current_value.unwrap_or_default(),
            direction,
        });
    }
    changes
}

fn find_constraint(capability: &Capability, kind: &str) -> Option<u64> {
    capability
        .constraints()
        .iter()
        .find_map(|constraint| match constraint {
            Constraint::MaxRequestBytes(value) if kind == "max_request_bytes" => Some(value.get()),
            Constraint::MaxResponseBytes(value) if kind == "max_response_bytes" => {
                Some(value.get())
            }
            _ => None,
        })
}

fn push_retarget(field: &'static str, previous: &str, current: &str, out: &mut Vec<Retarget>) {
    if previous != current {
        out.push(Retarget {
            field,
            previous: previous.to_owned(),
            current: current.to_owned(),
        });
    }
}

fn find<'a>(capabilities: &'a [Capability], name: &str) -> Option<&'a Capability> {
    capabilities
        .iter()
        .find(|capability| capability.name() == name)
}
