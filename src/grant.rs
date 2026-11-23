#![forbid(unsafe_code)]
//! Approved, immutable deployment grants: the independently accepted ceiling.
//!
//! A grant binds — atomically (ADR-0004's approval-scope tuple) — the artifact
//! digest, the policy and entity-schema digests, the adapter identity, the
//! provider account and credential reference, the permitted node, the replica
//! ceiling and the durable cumulative operation budget. No field can be
//! remapped while retaining the grant: a changed tuple is a new grant with a
//! new id, and an ordinary controller cannot approve ceilings (INV-006/011/012).
//! Instances admit against a grant by exact match on every tuple field the
//! scheduler presents (principal, digests, adapter, account, credential
//! reference and node), under the replica ceiling and budget. Accounting
//! persists across replacement — a cloned instance never receives fresh
//! budgets, and a replacement never resets the counters (fail closed on loss,
//! INV-005).
//!
//! The artifact digest binds bytes; it does not make the artifact trusted
//! (INV-007), and nothing here grants runtime authority: the gateway consults
//! this registry later.

use std::collections::HashMap;
use std::{error::Error, fmt};

const MAX_FIELD_BYTES: usize = 128;

/// The ordinary controller's request: what a scheduler may ask for. It is
/// deliberately NOT the ceiling path — approving a grant from a request is a
/// separate, independently administered action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantRequest {
    principal: String,
    artifact_digest: String,
    policy_digest: String,
    schema_digest: String,
    adapter: String,
    provider_account: String,
    credential_reference: String,
    node: String,
    replica_ceiling: u32,
    budget_total: u64,
}

impl GrantRequest {
    /// A request with the full tuple. Structurally validated, never repaired.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        principal: impl Into<String>,
        artifact_digest: impl Into<String>,
        policy_digest: impl Into<String>,
        schema_digest: impl Into<String>,
        adapter: impl Into<String>,
        provider_account: impl Into<String>,
        credential_reference: impl Into<String>,
        node: impl Into<String>,
        replica_ceiling: u32,
        budget_total: u64,
    ) -> Result<Self, GrantError> {
        let request = Self {
            principal: principal.into(),
            artifact_digest: artifact_digest.into(),
            policy_digest: policy_digest.into(),
            schema_digest: schema_digest.into(),
            adapter: adapter.into(),
            provider_account: provider_account.into(),
            credential_reference: credential_reference.into(),
            node: node.into(),
            replica_ceiling,
            budget_total,
        };
        let valid = request.principal.len() <= MAX_FIELD_BYTES
            && !request.principal.is_empty()
            && request.artifact_digest.len() <= MAX_FIELD_BYTES
            && !request.artifact_digest.is_empty()
            && request.policy_digest.len() <= MAX_FIELD_BYTES
            && !request.policy_digest.is_empty()
            && request.schema_digest.len() <= MAX_FIELD_BYTES
            && !request.schema_digest.is_empty()
            && request.adapter.len() <= MAX_FIELD_BYTES
            && !request.adapter.is_empty()
            && request.provider_account.len() <= MAX_FIELD_BYTES
            && !request.provider_account.is_empty()
            && request.credential_reference.len() <= MAX_FIELD_BYTES
            && !request.credential_reference.is_empty()
            && request.node.len() <= MAX_FIELD_BYTES
            && !request.node.is_empty()
            && request.replica_ceiling > 0
            && request.budget_total > 0;
        if valid {
            Ok(request)
        } else {
            Err(GrantError::InvalidRequest)
        }
    }
}

/// An approved deployment grant. Private fields: the only constructor is the
/// registry's approval path, and every field is immutable afterwards.
///
/// ```compile_fail
/// use sovereign::grant::DeploymentGrant;
/// let grant = DeploymentGrant { grant_id: 1, epoch: 1, request: todo!() };
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeploymentGrant {
    grant_id: u64,
    /// Monotonic; budget operations must present the epoch they were admitted
    /// under. Stale epochs deny.
    epoch: u64,
    request: GrantRequest,
    /// Durable cumulative accounting at deployment-grant scope. A cloned or
    /// replaced instance never resets these; only explicit renewal does.
    reserved: u64,
    spent: u64,
}

impl DeploymentGrant {
    /// Registry-local opaque handle; never a credential.
    pub fn grant_id(&self) -> u64 {
        self.grant_id
    }

    /// The current budget epoch.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The approved replica ceiling.
    pub fn replica_ceiling(&self) -> u32 {
        self.request.replica_ceiling
    }

    /// The approved durable budget total.
    pub fn budget_total(&self) -> u64 {
        self.request.budget_total
    }

    /// Budget reserved by live instances (never reset by replacement).
    pub fn budget_reserved(&self) -> u64 {
        self.reserved
    }

    /// Budget already spent (cumulative across every instance of the grant).
    pub fn budget_spent(&self) -> u64 {
        self.spent
    }

    /// The bound provider account (immutable; retargeting is a new grant).
    pub fn provider_account(&self) -> &str {
        &self.request.provider_account
    }

    /// The bound credential reference (immutable; retargeting is a new grant).
    pub fn credential_reference(&self) -> &str {
        &self.request.credential_reference
    }

    /// The bound permitted node (immutable; cross-node admission denies in V0).
    pub fn node(&self) -> &str {
        &self.request.node
    }

    /// The bound artifact digest (bytes, not trust — INV-007).
    pub fn artifact_digest(&self) -> &str {
        &self.request.artifact_digest
    }

    /// The bound policy digest.
    pub fn policy_digest(&self) -> &str {
        &self.request.policy_digest
    }

    /// The bound entity-schema digest.
    pub fn schema_digest(&self) -> &str {
        &self.request.schema_digest
    }

    /// The bound adapter identity.
    pub fn adapter(&self) -> &str {
        &self.request.adapter
    }

    /// The workload principal this grant was approved for.
    pub fn principal(&self) -> &str {
        &self.request.principal
    }
}

/// An admission or lifecycle failure. Every variant denies; reasons name the
/// failure class without echoing request strings (INV-005/013).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GrantError {
    /// The request was structurally invalid.
    InvalidRequest,
    /// No grant with the presented id exists.
    NoSuchGrant,
    /// A presented digest or tuple identity field does not match the approved
    /// tuple. The tuple binds atomically.
    DigestMismatch,
    /// The presented principal does not match the grant's approved workload.
    PrincipalMismatch,
    /// The instance is not on the grant's permitted node (V0: single node).
    WrongNode,
    /// The replica ceiling is exhausted; cloning denies.
    ReplicaCeilingExhausted,
    /// The durable budget is exhausted.
    BudgetExhausted,
    /// The presented budget epoch is stale; only the current epoch spends.
    StaleEpoch,
    /// The grant is revoked.
    GrantRevoked,
    /// The binding does not exist.
    NoSuchBinding,
    /// An ordinary controller cannot re-approve or retarget an existing
    /// ceiling: the substitution path (retargeted account, credential
    /// reference, adapter or node under an unchanged grant) denies, and
    /// approving the change is a new grant through the approval path.
    TupleImmutable,
}

impl fmt::Display for GrantError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest => write!(f, "grant request is structurally invalid"),
            Self::NoSuchGrant => write!(f, "no grant with the presented id exists"),
            Self::DigestMismatch => write!(
                f,
                "the presented tuple fields do not match the approved tuple; the tuple binds atomically"
            ),
            Self::PrincipalMismatch => write!(
                f,
                "the presented principal does not match the grant's approved workload"
            ),
            Self::WrongNode => write!(
                f,
                "the instance is not on the grant's permitted node; cross-node use is rejected"
            ),
            Self::ReplicaCeilingExhausted => write!(
                f,
                "the approved replica ceiling is exhausted; cloning denies"
            ),
            Self::BudgetExhausted => write!(f, "the approved durable budget is exhausted"),
            Self::StaleEpoch => write!(
                f,
                "the presented budget epoch is stale; only the current epoch spends"
            ),
            Self::GrantRevoked => write!(f, "the grant is revoked"),
            Self::NoSuchBinding => write!(f, "the binding does not exist"),
            Self::TupleImmutable => write!(
                f,
                "an approved tuple cannot be retargeted under an unchanged grant; a changed tuple is a new grant through the approval path"
            ),
        }
    }
}

impl Error for GrantError {}

/// One instance's live reservation against a grant. `epoch` and `reserved` are
/// persisted for #048 lifecycle and spend linearization.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(dead_code)]
struct Binding {
    principal: String,
    epoch: u64,
    reserved: u64,
}

/// The grant registry: approval is the ceiling path; everything else is
/// checked admission against an existing ceiling. Mutations take `&mut self`
/// — the gateway wiring should hold it behind a mutex.
///
/// ```compile_fail
/// use sovereign::grant::GrantRegistry;
/// let registry = GrantRegistry { next_grant_id: 1, grants: Default::default(), bindings: Default::default() };
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GrantRegistry {
    next_grant_id: u64,
    grants: HashMap<u64, DeploymentGrant>,
    /// Live instance reservations by grant id: (principal, epoch, reserved).
    bindings: HashMap<u64, Vec<Binding>>,
}

impl GrantRegistry {
    /// An empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// The current state of one grant, if it exists. Read-only; the returned
    /// clone is a snapshot, not authority.
    pub fn grant(&self, grant_id: u64) -> Result<DeploymentGrant, GrantError> {
        self.grants
            .get(&grant_id)
            .cloned()
            .ok_or(GrantError::NoSuchGrant)
    }

    /// The ceiling path: approve a grant from a request. Grant ids are opaque
    /// registry-local handles. Approval records the full tuple; nothing is
    /// derived from the scheduler's later claims.
    pub fn approve(&mut self, request: GrantRequest) -> DeploymentGrant {
        let grant_id = self.next_grant_id;
        self.next_grant_id += 1;
        let grant = DeploymentGrant {
            grant_id,
            epoch: 1,
            request,
            reserved: 0,
            spent: 0,
        };
        self.grants.insert(grant_id, grant.clone());
        grant
    }

    /// Attempt to retarget an existing grant (the substitution path): denied
    /// always. A changed tuple is a new grant through `approve`; an ordinary
    /// controller never re-approves a ceiling in place (INV-006/011/012).
    pub fn retarget(&mut self, grant_id: u64, _request: GrantRequest) -> Result<(), GrantError> {
        self.grants.get(&grant_id).ok_or(GrantError::NoSuchGrant)?;
        Err(GrantError::TupleImmutable)
    }

    /// Admit an instance against a grant. Atomic checks: every presented
    /// tuple field must match the approved grant, the replica ceiling must
    /// not be exhausted by live bindings, and the durable budget must cover
    /// the reservation. Admission RESERVES budget; it never resets counters.
    #[allow(clippy::too_many_arguments)]
    pub fn admit_instance(
        &mut self,
        grant_id: u64,
        principal: &str,
        artifact_digest: &str,
        policy_digest: &str,
        schema_digest: &str,
        adapter: &str,
        provider_account: &str,
        credential_reference: &str,
        node: &str,
    ) -> Result<DeploymentGrant, GrantError> {
        let (matched, _ceiling, remaining_budget) = self.check(
            grant_id,
            principal,
            artifact_digest,
            policy_digest,
            schema_digest,
            adapter,
            provider_account,
            credential_reference,
            node,
        )?;
        let live = self.bindings.entry(grant_id).or_default();
        let already = live
            .iter()
            .filter(|binding| binding.principal == principal)
            .count();
        // One workload occupies one replica of the grant; readmission of the
        // same principal is a clone attempt and counts against the ceiling.
        if already >= 1 || live.len() as u32 >= matched.replica_ceiling() {
            return Err(GrantError::ReplicaCeilingExhausted);
        }
        if remaining_budget == 0 {
            return Err(GrantError::BudgetExhausted);
        }
        // The per-replica reservation is the approved budget divided by the
        // ceiling, so concurrent admissions share the durable budget
        // proportionally and exhaustion fails closed. #048 expands exact
        // reservation semantics; this is the accounting #24 requires.
        let reservation = (matched.budget_total() / matched.replica_ceiling() as u64).max(1);
        if remaining_budget < reservation {
            return Err(GrantError::BudgetExhausted);
        }
        live.push(Binding {
            principal: principal.to_owned(),
            epoch: matched.epoch,
            reserved: reservation,
        });
        let grant = self.grants.get_mut(&grant_id).expect("checked above");
        grant.reserved += reservation;
        Ok(self.grants[&grant_id].clone())
    }

    /// Replace an instance's binding under the same grant: the reservation
    /// carries over with the accounting intact. Budget totals, spent counters
    /// and the epoch are UNCHANGED — replacement never resets durable
    /// accounting. Every presented tuple field is re-checked.
    #[allow(clippy::too_many_arguments)]
    pub fn replace_binding(
        &mut self,
        grant_id: u64,
        principal: &str,
        artifact_digest: &str,
        policy_digest: &str,
        schema_digest: &str,
        adapter: &str,
        provider_account: &str,
        credential_reference: &str,
        node: &str,
    ) -> Result<DeploymentGrant, GrantError> {
        self.check(
            grant_id,
            principal,
            artifact_digest,
            policy_digest,
            schema_digest,
            adapter,
            provider_account,
            credential_reference,
            node,
        )?;
        let live = self.bindings.entry(grant_id).or_default();
        let _position = live
            .iter()
            .position(|binding| binding.principal == principal)
            .ok_or(GrantError::NoSuchBinding)?;
        // The reservation and epoch carry over unchanged: the new instance
        // inherits the same durable accounting, never a fresh budget.
        Ok(self.grants[&grant_id].clone())
    }

    /// Explicit renewal: the ONLY path that starts a fresh budget epoch.
    /// Existing reservations end; stale epochs deny afterwards. This is the
    /// separately administered action, not something replacement reaches.
    pub fn renew(
        &mut self,
        grant_id: u64,
        budget_total: u64,
    ) -> Result<DeploymentGrant, GrantError> {
        if budget_total == 0 {
            return Err(GrantError::InvalidRequest);
        }
        let grant = self
            .grants
            .get_mut(&grant_id)
            .ok_or(GrantError::NoSuchGrant)?;
        grant.epoch += 1;
        grant.request.budget_total = budget_total;
        grant.reserved = 0;
        grant.spent = 0;
        self.bindings.remove(&grant_id);
        Ok(self.grants[&grant_id].clone())
    }

    /// Revoke a grant: further admissions and spending deny.
    pub fn revoke(&mut self, grant_id: u64) -> Result<(), GrantError> {
        let grant = self
            .grants
            .get_mut(&grant_id)
            .ok_or(GrantError::NoSuchGrant)?;
        if grant.epoch == 0 {
            return Err(GrantError::GrantRevoked);
        }
        grant.epoch = 0; // revoked marker: epoch 0 can never be presented
        self.bindings.remove(&grant_id);
        Ok(())
    }

    /// Spend budget under a presented epoch. The epoch must be current; the
    /// amount must fit within what remains after live reservations and prior
    /// spend (`spent + reserved + amount` must not exceed `budget_total`).
    pub fn spend(
        &mut self,
        grant_id: u64,
        epoch: u64,
        amount: u64,
    ) -> Result<DeploymentGrant, GrantError> {
        let grant = self
            .grants
            .get_mut(&grant_id)
            .ok_or(GrantError::NoSuchGrant)?;
        if grant.epoch == 0 {
            return Err(GrantError::GrantRevoked);
        }
        if grant.epoch != epoch {
            return Err(GrantError::StaleEpoch);
        }
        if grant
            .spent
            .saturating_add(grant.reserved)
            .saturating_add(amount)
            > grant.request.budget_total
        {
            return Err(GrantError::BudgetExhausted);
        }
        grant.spent += amount;
        Ok(self.grants[&grant_id].clone())
    }

    #[allow(clippy::too_many_arguments)]
    fn check(
        &self,
        grant_id: u64,
        principal: &str,
        artifact_digest: &str,
        policy_digest: &str,
        schema_digest: &str,
        adapter: &str,
        provider_account: &str,
        credential_reference: &str,
        node: &str,
    ) -> Result<(DeploymentGrant, u32, u64), GrantError> {
        let grant = self.grants.get(&grant_id).ok_or(GrantError::NoSuchGrant)?;
        if grant.epoch == 0 {
            return Err(GrantError::GrantRevoked);
        }
        if grant.request.principal != principal {
            return Err(GrantError::PrincipalMismatch);
        }
        if grant.request.artifact_digest != artifact_digest
            || grant.request.policy_digest != policy_digest
            || grant.request.schema_digest != schema_digest
        {
            return Err(GrantError::DigestMismatch);
        }
        if grant.request.adapter != adapter
            || grant.request.provider_account != provider_account
            || grant.request.credential_reference != credential_reference
        {
            return Err(GrantError::DigestMismatch);
        }
        if grant.request.node != node {
            return Err(GrantError::WrongNode);
        }
        let remaining_budget = grant
            .request
            .budget_total
            .saturating_sub(grant.spent)
            .saturating_sub(grant.reserved);
        Ok((grant.clone(), grant.replica_ceiling(), remaining_budget))
    }
}
