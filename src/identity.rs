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
//! identifier. Old generations, stale CIDs, revoked instances and endpoint
//! mismatches deny (INV-005), with structured reasons (INV-013).
//!
//! Records exist only through this registry: no `InstanceRecord` can be
//! constructed outside `launch`/`replace`, so every record is bound to an
//! approved [`LaunchApproval`] (principal, artifact digest, accepted policy
//! digest) and to the host facts observed at launch. This module is pure
//! declaration/lifecycle machinery; it grants no runtime authority, and the
//! future gateway wires it to the per-connection transport binding.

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
    /// The current generation for its workload.
    Active,
    /// Superseded by a later generation of the same workload.
    Superseded,
    /// Explicitly revoked; its facts can never authorize again.
    Revoked,
}

impl InstanceRecord {
    /// Registry-local opaque handle. No external meaning; never a credential.
    pub fn instance_id(&self) -> u64 {
        self.instance_id
    }

    /// The per-workload generation. Monotonic; only the current generation
    /// authorizes.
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

    /// The host facts this record was bound to.
    pub fn facts(&self) -> HostFacts {
        self.facts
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
    /// No instance matches the observed facts.
    UnknownInstance,
    /// The facts match a record that a later generation superseded.
    SupersededInstance,
    /// The facts match a record that was explicitly revoked.
    RevokedInstance,
    /// The referenced instance does not exist (lifecycle misuse).
    NoSuchInstance,
    /// The same facts are already bound to another instance; the host must
    /// not launch colliding endpoints.
    FactsAlreadyBound,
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
                "the observed facts belong to a superseded generation; only the current generation authorizes"
            ),
            Self::RevokedInstance => {
                write!(f, "the observed facts belong to a revoked instance")
            }
            Self::NoSuchInstance => write!(f, "lifecycle operation names a nonexistent instance"),
            Self::FactsAlreadyBound => write!(
                f,
                "host facts are already bound to another instance; launch refuses colliding endpoints"
            ),
        }
    }
}

impl Error for IdentityError {}

/// The launch registry. Identity lives here; guests and connections only ever
/// present facts.
///
/// No records exist outside the registry:
/// ```compile_fail
/// use sovereign::identity::InstanceRegistry;
/// let registry = InstanceRegistry { next_instance_id: 1, generations: Default::default(), by_id: Default::default(), by_facts: Default::default() };
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstanceRegistry {
    next_instance_id: u64,
    /// Per-workload current generation and the set of superseded records.
    generations: HashMap<String, u64>,
    by_id: HashMap<u64, InstanceRecord>,
    by_facts: HashMap<HostFacts, u64>,
}

impl InstanceRegistry {
    /// An empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Launch a new instance under an approved workload. The record's identity
    /// is derived from the approval and the observed host facts; nothing is
    /// taken from the guest. The first instance of a workload is generation 1.
    pub fn launch(
        &mut self,
        approval: LaunchApproval,
        facts: HostFacts,
    ) -> Result<InstanceRecord, IdentityError> {
        // Generations are monotonic per workload for the registry's lifetime:
        // a relaunch after revocation takes the NEXT generation, never a
        // reset — rollback epochs must not go backward.
        let generation = self
            .generations
            .get(approval.principal())
            .copied()
            .unwrap_or_default()
            + 1;
        self.bind(approval, facts, generation, None)
    }

    /// Replace an instance: the old record becomes stale (its facts can never
    /// authorize again, even if the CID is reused), and the new instance takes
    /// the next generation for the same workload. The new record may reuse
    /// the CID, never the old endpoint identity.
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
            return Err(IdentityError::NoSuchInstance);
        }
        if approval.principal() != previous_principal {
            // Replacement changes the instance, not the workload identity;
            // re-approving a different principal is a launch, not a replace.
            return Err(IdentityError::InvalidApproval);
        }
        if let Some(&existing) = self.by_facts.get(&facts) {
            let colliding =
                existing != instance_id && self.by_id[&existing].status() == Status::Active;
            if colliding {
                return Err(IdentityError::FactsAlreadyBound);
            }
        }
        let generation = self
            .generations
            .get(&previous_principal)
            .copied()
            .unwrap_or_default()
            + 1;
        let record = self.bind(approval, facts, generation, Some(instance_id))?;
        // Supersede only after the new binding succeeded. The old record
        // stays reachable through by_facts when its facts differ from the
        // replacement's, so reconnects with the old facts get the precise
        // SupersededInstance denial instead of a bare UnknownInstance.
        if let Some(old) = self.by_id.get_mut(&instance_id) {
            old.status = Status::Superseded;
        }
        Ok(record)
    }

    /// Revoke an instance: its facts can never authorize again.
    pub fn revoke(&mut self, instance_id: u64) -> Result<(), IdentityError> {
        let record = self
            .by_id
            .get(&instance_id)
            .ok_or(IdentityError::NoSuchInstance)?;
        if record.status() != Status::Active {
            return Err(IdentityError::NoSuchInstance);
        }
        // The record stays reachable through by_facts so a reconnect with
        // the revoked facts gets the precise RevokedInstance denial; a later
        // launch binding the same facts rebinds the map to the new record.
        if let Some(revoked) = self.by_id.get_mut(&instance_id) {
            revoked.status = Status::Revoked;
        }
        Ok(())
    }

    /// Resolve observed host facts to the current authorized instance.
    /// Structurally identity-deriving: there is no principal-name input, so a
    /// spoofed guest ID has no path. Stale generations, revoked instances and
    /// mismatched endpoints deny with the reason.
    pub fn authorize(&self, facts: HostFacts) -> Result<InstanceRecord, IdentityError> {
        let instance_id = self
            .by_facts
            .get(&facts)
            .ok_or(IdentityError::UnknownInstance)?;
        let record = &self.by_id[instance_id];
        match record.status() {
            Status::Active => Ok(record.clone()),
            Status::Superseded => Err(IdentityError::SupersededInstance),
            Status::Revoked => Err(IdentityError::RevokedInstance),
        }
    }

    fn bind(
        &mut self,
        approval: LaunchApproval,
        facts: HostFacts,
        generation: u64,
        replacing: Option<u64>,
    ) -> Result<InstanceRecord, IdentityError> {
        if let Some(&existing) = self.by_facts.get(&facts) {
            // Allowing a rebinding here would let two instances share an
            // endpoint; the host must never launch colliding facts. The one
            // exception is the record a replacement is superseding, which is
            // still Active until the new binding succeeds.
            let colliding =
                Some(existing) != replacing && self.by_id[&existing].status() == Status::Active;
            if colliding {
                return Err(IdentityError::FactsAlreadyBound);
            }
        }
        let instance_id = self.next_instance_id;
        self.next_instance_id += 1;
        let record = InstanceRecord {
            instance_id,
            generation,
            approval,
            facts,
            status: Status::Active,
        };
        self.generations.insert(
            record.principal().to_owned(),
            generation.max(
                self.generations
                    .get(record.principal())
                    .copied()
                    .unwrap_or_default(),
            ),
        );
        self.by_id.insert(instance_id, record.clone());
        self.by_facts.insert(facts, instance_id);
        Ok(record)
    }
}
