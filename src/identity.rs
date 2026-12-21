#![forbid(unsafe_code)]
//! The host-side instance registry: trusted workload identity binding.
//!
//! Identity is **derived from approved host facts, never presented** (INV-010):
//! [`InstanceRegistry::authorize`] consumes only the facts a host observes from
//! kernel credentials (CID, PID, UID) — the same unforgeable peer facts the
//! transport layer uses — and returns the one record those facts belong to.
//! There is no code path where a caller or guest supplies a principal name and
//! receives authority, so a hostile guest cannot obtain another workload's
//! permissions by supplying an identity string or reusing a transport
//! identifier.
//!
//! One workload has at most one **Active** generation at a time: launching a
//! principal again (the stop-and-relaunch path) supersedes the previous
//! instance, and replacement or revocation ends the old authority with a
//! precise denial reason (INV-005/013). Generations are monotonic per
//! workload and never reset. Records exist only through this registry, bound
//! at launch to an approved [`LaunchApproval`] (principal, artifact digest,
//! accepted policy digest). This module is declaration/lifecycle machinery;
//! it grants no runtime authority, and the future gateway wires it to the
//! per-connection transport binding.
//!
//! Mutating operations take `&mut self`, so a single registry owner mediates
//! all lifecycle changes; the gateway wiring should hold it behind a mutex
//! rather than cloning registries across threads.

use std::collections::HashMap;
use std::{error::Error, fmt};

/// The facts a host observes about an instance, never claimed by the guest.
/// CID, PID and UID come from the launch record and from kernel peer
/// credentials on the connection path — attacker-controlled strings never
/// reach this type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HostFacts {
    /// The guest context identifier the host assigned at launch. Reusable
    /// across instances; never authoritative on its own.
    pub cid: u32,
    /// The host PID of the instance's VMM/endpoint owner.
    pub pid: u32,
    /// The host UID of that process.
    pub uid: u32,
}

/// The operator-accepted launch approval: what the host declares about a
/// workload, bound into the record at launch and immutable afterwards.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchApproval {
    principal: String,
    artifact_digest: String,
    policy_digest: String,
}

impl LaunchApproval {
    /// A new approval. The digests are binding metadata for the future
    /// gateway (the #22 compiler digest, the artifact digest); they are not
    /// runtime authority here. Inputs are validated structurally, never
    /// repaired.
    pub fn new(
        principal: impl Into<String>,
        artifact_digest: impl Into<String>,
        policy_digest: impl Into<String>,
    ) -> Result<Self, IdentityError> {
        let principal = principal.into();
        let artifact_digest = artifact_digest.into();
        let policy_digest = policy_digest.into();
        if principal.is_empty()
            || principal.len() > 128
            || artifact_digest.is_empty()
            || artifact_digest.len() > 128
            || policy_digest.is_empty()
            || policy_digest.len() > 128
        {
            return Err(IdentityError::InvalidApproval);
        }
        Ok(Self {
            principal,
            artifact_digest,
            policy_digest,
        })
    }

    /// The workload this approval names. Host-declared; a guest string with
    /// the same spelling authorizes nothing.
    pub fn principal(&self) -> &str {
        &self.principal
    }
}

/// One registry-bound instance: opaque ID, per-workload generation, the
/// approved identity and the launch facts. Private fields — records exist only
/// through the registry.
///
/// ```compile_fail
/// use sovereign::identity::InstanceRecord;
/// let record = InstanceRecord { instance_id: 1, generation: 1 };
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstanceRecord {
    instance_id: u64,
    generation: u64,
    approval: LaunchApproval,
    facts: HostFacts,
    status: Status,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    /// The current active generation for its workload. At most one record
    /// per workload is Active at any time.
    Active,
    /// Superseded by a later generation of the same workload; its facts
    /// deny with the supersession named.
    Superseded,
    /// Explicitly revoked; its facts deny with the revocation named.
    Revoked,
}

impl InstanceRecord {
    /// Registry-local opaque handle. No external meaning; never a credential.
    pub fn instance_id(&self) -> u64 {
        self.instance_id
    }

    /// The per-workload generation. Monotonic and never reset; only the
    /// workload's single Active record authorizes.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The approved workload identity derived from host state.
    pub fn principal(&self) -> &str {
        self.approval.principal()
    }

    /// The bound artifact digest (immutable after launch).
    pub fn artifact_digest(&self) -> &str {
        &self.approval.artifact_digest
    }

    /// The bound accepted-policy digest (immutable after launch).
    pub fn policy_digest(&self) -> &str {
        &self.approval.policy_digest
    }

    fn status(&self) -> Status {
        self.status
    }
}

/// A lookup or lifecycle failure. Every variant denies; none echoes
/// guest-controlled strings (INV-005/013).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityError {
    /// The approval record itself was structurally invalid.
    InvalidApproval,
    /// No instance is bound to the observed facts.
    UnknownInstance,
    /// The facts belong to a record that a later generation superseded.
    SupersededInstance,
    /// The facts belong to a record that was explicitly revoked.
    RevokedInstance,
    /// The referenced instance does not exist at all.
    NoSuchInstance,
    /// The referenced instance exists but is no longer active (superseded
    /// or revoked); lifecycle operations cannot target it again.
    InstanceNotActive,
    /// The same facts are already bound to another active instance; the host
    /// must not launch colliding endpoints.
    FactsAlreadyBound,
    /// A replacement approval names a different workload than the instance
    /// it replaces — the cross-workload substitution path.
    PrincipalMismatch,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidApproval => write!(f, "launch approval is structurally invalid"),
            Self::UnknownInstance => {
                write!(f, "no instance is bound to the observed host facts")
            }
            Self::SupersededInstance => write!(
                f,
                "the observed facts belong to a superseded generation; only the workload's current active generation authorizes"
            ),
            Self::RevokedInstance => {
                write!(f, "the observed facts belong to a revoked instance")
            }
            Self::NoSuchInstance => write!(f, "lifecycle operation names a nonexistent instance"),
            Self::InstanceNotActive => write!(
                f,
                "lifecycle operation targets an instance that is no longer active"
            ),
            Self::FactsAlreadyBound => write!(
                f,
                "host facts are already bound to another active instance; launch refuses colliding endpoints"
            ),
            Self::PrincipalMismatch => write!(
                f,
                "replacement approval names a different workload; replacement cannot re-approve identity"
            ),
        }
    }
}

impl Error for IdentityError {}

/// The launch registry. Identity lives here; guests and connections only ever
/// present facts. One Active record per workload at any time.
///
/// No records exist outside the registry:
/// ```compile_fail
/// use sovereign::identity::InstanceRegistry;
/// let registry = InstanceRegistry { next_instance_id: 1, generations: Default::default(), by_id: Default::default(), by_facts: Default::default(), by_principal: Default::default() };
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstanceRegistry {
    next_instance_id: u64,
    /// Per-workload generation counters, monotonic for the registry's
    /// lifetime and never reset.
    generations: HashMap<String, u64>,
    by_id: HashMap<u64, InstanceRecord>,
    by_facts: HashMap<HostFacts, u64>,
    /// The single Active instance id per workload, if any.
    by_principal: HashMap<String, u64>,
}

impl InstanceRegistry {
    /// An empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Launch a new instance under an approved workload. The record's identity
    /// is derived from the approval and the observed host facts; nothing is
    /// taken from the guest. A workload has at most one Active instance, so
    /// launching an already-launched principal supersedes the previous
    /// instance — the stop-and-relaunch path never leaves the old instance
    /// authorized. Generations are monotonic and never reset.
    pub fn launch(
        &mut self,
        approval: LaunchApproval,
        facts: HostFacts,
    ) -> Result<InstanceRecord, IdentityError> {
        let principal = approval.principal().to_owned();
        let previous_active = self.by_principal.get(&principal).copied();
        let record = self.bind(approval, facts, None)?;
        if let Some(previous) = previous_active {
            // Supersede only after the new binding succeeded, so a failed
            // launch leaves the old instance untouched. The old facts stay
            // reachable for the precise denial reason.
            if let Some(old) = self.by_id.get_mut(&previous) {
                old.status = Status::Superseded;
            }
        }
        self.by_principal.insert(principal, record.instance_id());
        Ok(record)
    }

    /// Replace an instance: the old record becomes superseded (its facts can
    /// never authorize again, even if the CID is reused), and the new
    /// instance takes the next generation of the same workload. Replacement
    /// cannot re-approve a different principal — that is a launch, and the
    /// attempt is the cross-workload substitution path.
    pub fn replace(
        &mut self,
        instance_id: u64,
        approval: LaunchApproval,
        facts: HostFacts,
    ) -> Result<InstanceRecord, IdentityError> {
        let (previous_principal, previous_active) = {
            let previous = self
                .by_id
                .get(&instance_id)
                .ok_or(IdentityError::NoSuchInstance)?;
            (
                previous.principal().to_owned(),
                previous.status() == Status::Active,
            )
        };
        if !previous_active {
            return Err(IdentityError::InstanceNotActive);
        }
        if approval.principal() != previous_principal {
            return Err(IdentityError::PrincipalMismatch);
        }
        let record = self.bind(approval, facts, Some(instance_id))?;
        // Supersede only after the new binding succeeded. The old record
        // stays reachable through by_facts when its facts differ from the
        // replacement's, so reconnects with the old facts get the precise
        // SupersededInstance denial.
        if let Some(old) = self.by_id.get_mut(&instance_id) {
            old.status = Status::Superseded;
        }
        self.by_principal
            .insert(record.principal().to_owned(), record.instance_id());
        Ok(record)
    }

    /// Revoke an instance: its facts can never authorize again.
    pub fn revoke(&mut self, instance_id: u64) -> Result<(), IdentityError> {
        let (principal, active) = {
            let record = self
                .by_id
                .get(&instance_id)
                .ok_or(IdentityError::NoSuchInstance)?;
            (
                record.principal().to_owned(),
                record.status() == Status::Active,
            )
        };
        if !active {
            return Err(IdentityError::InstanceNotActive);
        }
        // The record stays reachable through by_facts so a reconnect with
        // the revoked facts gets the precise RevokedInstance denial; a later
        // launch binding the same facts rebinds the map to the new record.
        if let Some(revoked) = self.by_id.get_mut(&instance_id) {
            revoked.status = Status::Revoked;
        }
        self.by_principal.remove(&principal);
        Ok(())
    }

    /// Resolve observed host facts to the current authorized instance.
    /// Structurally identity-deriving: there is no principal-name input, so a
    /// spoofed guest ID has no path. Superseded generations, revoked
    /// instances and unknown or mutated facts deny with the reason. Wrong
    /// PID or UID facts are simply not bound to any instance: they deny as
    /// unknown facts.
    pub fn authorize(&self, facts: HostFacts) -> Result<&InstanceRecord, IdentityError> {
        let instance_id = self
            .by_facts
            .get(&facts)
            .ok_or(IdentityError::UnknownInstance)?;
        let record = &self.by_id[instance_id];
        match record.status() {
            Status::Active => Ok(record),
            Status::Superseded => Err(IdentityError::SupersededInstance),
            Status::Revoked => Err(IdentityError::RevokedInstance),
        }
    }

    /// The single enforcement point for the two bind-time invariants: facts
    /// may not collide with another active instance (the record a
    /// replacement supersedes is exempt until the new binding succeeds), and
    /// generations advance monotonically per workload without ever resetting.
    fn bind(
        &mut self,
        approval: LaunchApproval,
        facts: HostFacts,
        replacing: Option<u64>,
    ) -> Result<InstanceRecord, IdentityError> {
        if let Some(&existing) = self.by_facts.get(&facts) {
            let colliding = existing != replacing.unwrap_or(u64::MAX) && self.is_active(existing);
            if colliding {
                return Err(IdentityError::FactsAlreadyBound);
            }
        }
        let generation = self
            .generations
            .get(approval.principal())
            .copied()
            .unwrap_or_default()
            + 1;
        let instance_id = self.next_instance_id;
        self.next_instance_id += 1;
        let record = InstanceRecord {
            instance_id,
            generation,
            approval,
            facts,
            status: Status::Active,
        };
        self.generations
            .insert(record.principal().to_owned(), generation);
        self.by_id.insert(instance_id, record.clone());
        self.by_facts.insert(facts, instance_id);
        Ok(record)
    }

    fn is_active(&self, instance_id: u64) -> bool {
        self.by_id
            .get(&instance_id)
            .is_some_and(|record| record.status() == Status::Active)
    }
}
