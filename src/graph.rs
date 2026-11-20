#![forbid(unsafe_code)]
//! The authority graph: one canonical semantic representation of a manifest.
//!
//! Normalisation turns a parsed version-1 manifest into the canonical set of
//! declared authority edges for its workload. Equivalent input — reordered
//! capabilities, reordered or differently named declarations — yields an
//! identical graph; different declared authority yields a different graph.
//! Every declared constraint is preserved exactly; nothing is merged,
//! intersected or synthesised, so a normalisation collision or dropped
//! constraint cannot widen reachable authority (INV-005/011/012).
//!
//! A graph is still a **DECLARED** representation: comparing graphs is
//! structural equality of declarations, not policy containment, and grants no
//! authority, admission or enforcement (ADR-0004, INV-014).

use crate::authority::{Constraint, Operation, Resource, Workload};
use crate::manifest::Manifest;

/// One declared authority edge: an exact operation applied to an exact
/// resource under one capability's conjunctive constraint set.
///
/// Constructing one directly is impossible; edges exist only inside graphs
/// produced from parsed manifests:
/// ```compile_fail
/// use sovereign::authority::{Operation, Resource};
/// use sovereign::graph::Entry;
/// let entry = Entry {
///     operation: Operation::new("op").unwrap(),
///     resource: Resource::new("n", "o", "r").unwrap(),
///     constraints: Vec::new(),
/// };
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    operation: Operation,
    resource: Resource,
    constraints: Vec<Constraint>,
}

impl Entry {
    /// The exact declared operation.
    pub fn operation(&self) -> &Operation {
        &self.operation
    }

    /// The exact declared resource.
    pub fn resource(&self) -> &Resource {
        &self.resource
    }

    /// The exact conjunctive constraints, canonicalised by kind. This is the
    /// complete declared set: no constraint is dropped or generalised here.
    pub fn constraints(&self) -> &[Constraint] {
        &self.constraints
    }

    /// Total order over declared authority: operation, then resource, then
    /// constraints. Used only to canonicalise; it never conflates distinct
    /// declarations, because every component participates.
    fn key(&self) -> EntryKey<'_> {
        (
            self.operation.as_str(),
            self.resource.namespace(),
            self.resource.owner(),
            self.resource.name(),
            self.constraints
                .iter()
                .map(constraint_key)
                .collect::<Vec<_>>(),
        )
    }
}

/// The concrete comparison key of one edge: every declared component
/// participates, so no two distinct authorities share a key.
type EntryKey<'a> = (&'a str, &'a str, &'a str, &'a str, Vec<(u8, u64)>);

/// Constraints order by kind then limit, mirroring the authority module's
/// canonical kind order so an edge's constraint list stays canonical.
fn constraint_key(constraint: &Constraint) -> (u8, u64) {
    match constraint {
        Constraint::MaxRequestBytes(limit) => (0, limit.get()),
        Constraint::MaxResponseBytes(limit) => (1, limit.get()),
    }
}

/// The canonical normalised authority of one manifest.
///
/// Graph equality is structural equality of declared authority: equivalent
/// manifests normalise to equal graphs, and differing authority to different
/// graphs. It is not policy containment or enforcement.
///
/// Fields are private: the only constructor is [`AuthorityGraph::of`], so no
/// graph exists that was not derived from a fully parsed manifest:
/// ```compile_fail
/// use sovereign::authority::Workload;
/// use sovereign::graph::AuthorityGraph;
/// let graph = AuthorityGraph { workload: Workload::new("w").unwrap(), entries: Vec::new() };
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityGraph {
    workload: Workload,
    entries: Vec<Entry>,
}

impl AuthorityGraph {
    /// Normalise one parsed manifest. Infallible: the parser rejected every
    /// invalid shape, and normalisation has no path that could degrade into
    /// acceptance.
    pub fn of(manifest: &Manifest) -> Self {
        let mut entries: Vec<Entry> = manifest
            .capabilities()
            .iter()
            .map(|capability| Entry {
                // The capability name is a declaration handle, not authority;
                // it deliberately does not participate in the graph.
                operation: capability.operation().clone(),
                resource: capability.resource().clone(),
                constraints: capability.constraints().to_vec(),
            })
            .collect();
        // Canonical order first, then remove exact structural duplicates.
        // Deduplication never uses a hash or partial key: a collision between
        // distinct authorities is structurally impossible here.
        entries.sort_unstable_by(|a, b| a.key().cmp(&b.key()));
        entries.dedup();
        Self {
            workload: manifest.workload().clone(),
            entries,
        }
    }

    /// The single declared workload of the source manifest.
    pub fn workload(&self) -> &Workload {
        &self.workload
    }

    /// The canonical declared edges, in canonical order.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Whether the manifest declared no capabilities at all.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
