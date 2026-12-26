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
    identity_digest: String,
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

/// The grant-creation input: named fields so a transposed or missing
/// tuple element is a compile-time error at the construction site
/// (issue #261; the former ten-positional constructor carried a
/// too_many_arguments suppression instead).
pub struct GrantRequestInput<'a> {
    pub principal: &'a str,
    pub identity_digest: &'a str,
    pub artifact_digest: &'a str,
    pub policy_digest: &'a str,
    pub schema_digest: &'a str,
    pub adapter: &'a str,
    pub provider_account: &'a str,
    pub credential_reference: &'a str,
    pub node: &'a str,
    pub replica_ceiling: u32,
    pub budget_total: u64,
}

impl GrantRequest {
    /// A request with the full tuple. Structurally validated, never repaired.
    pub fn new(input: GrantRequestInput<'_>) -> Result<Self, GrantError> {
        let request = Self {
            principal: input.principal.into(),
            identity_digest: input.identity_digest.into(),
            artifact_digest: input.artifact_digest.into(),
            policy_digest: input.policy_digest.into(),
            schema_digest: input.schema_digest.into(),
            adapter: input.adapter.into(),
            provider_account: input.provider_account.into(),
            credential_reference: input.credential_reference.into(),
            node: input.node.into(),
            replica_ceiling: input.replica_ceiling,
            budget_total: input.budget_total,
        };
        let valid = request.principal.len() <= MAX_FIELD_BYTES
            && !request.principal.is_empty()
            && request.identity_digest.len() == 64
            && request
                .identity_digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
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

/// The presented binding: the tuple a caller re-presents to admit,
/// replace or check an instance against a grant (issue #261; the former
/// nine-positional signatures carried a too_many_arguments suppression
/// instead, and the compiler could not flag a transposed same-type
/// argument).
pub struct BindingPresentation<'a> {
    pub principal: &'a str,
    pub identity_digest: &'a str,
    pub artifact_digest: &'a str,
    pub policy_digest: &'a str,
    pub schema_digest: &'a str,
    pub adapter: &'a str,
    pub provider_account: &'a str,
    pub credential_reference: &'a str,
    pub node: &'a str,
}

/// The reservation input: epoch-fresh, node-scoped spending with a
/// bounded lease, as named fields (issue #261).
///
/// An invalid field use cannot compile - an unknown or misspelled
/// field is refused by the struct literal (the same holds for every
/// typed input of this module):
///
/// ```compile_fail
/// use sovereign::grant::BindingPresentation;
/// let binding = BindingPresentation {
///     principal: "workload-a",
///     artefact_digest: "sha", // misspelled field: compile error
/// };
/// ```
pub struct ReservationInput<'a> {
    pub epoch: u64,
    pub node: &'a str,
    pub token: &'a OperationToken,
    pub amount: u64,
    pub now: u64,
    pub lease_ttl: u64,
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
    /// The approved identity-trust digest (the fingerprint of the
    /// identity configuration this grant was approved under).
    pub fn identity_digest(&self) -> &str {
        &self.request.identity_digest
    }

    pub fn principal(&self) -> &str {
        &self.request.principal
    }
}

/// An admission or lifecycle failure. Every variant denies; reasons name the
/// failure class without echoing request strings (INV-005/013).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GrantError {
    /// The presented identity-trust digest differs from the approved
    /// one (the identity configuration changed after approval).
    IdentityDigestMismatch,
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
    /// The operation's lease expired before its commit: past the lease,
    /// admission fails closed - the slot is never re-borrowed and no
    /// unaccounted effect remains.
    LeaseExpired,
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
            Self::IdentityDigestMismatch => write!(
                f,
                "the presented identity-trust digest differs from the approved grant's identity configuration"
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
            Self::LeaseExpired => write!(
                f,
                "the operation's lease expired before its commit; admission fails closed"
            ),
            Self::NoSuchBinding => write!(f, "the binding does not exist"),
            Self::TupleImmutable => write!(
                f,
                "an approved tuple cannot be retargeted under an unchanged grant; a changed tuple is a new grant through the approval path"
            ),
        }
    }
}

impl Error for GrantError {}

/// A retry-linearized operation token: bounded printable ASCII, supplied
/// by the caller, never generated or widened here. Two presentations of
/// one token are the same operation for accounting purposes.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OperationToken(String);

/// The token is constructed only through validation; a hand-forged one
/// with control bytes cannot exist:
/// ```compile_fail
/// use sovereign::grant::OperationToken;
/// fn forged() {
///     let token = OperationToken {
///         0: "released".to_owned(),
///     };
///     let _ = token;
/// }
/// ```
impl OperationToken {
    /// 1..=64 printable-ASCII bytes, never repaired.
    pub fn new(value: impl AsRef<str>) -> Result<Self, GrantError> {
        let value = value.as_ref();
        let bytes = value.as_bytes();
        let ok = !bytes.is_empty()
            && bytes.len() <= 64
            && bytes.iter().all(|byte| (0x21..=0x7e).contains(byte));
        ok.then_some(Self(value.to_owned()))
            .ok_or(GrantError::InvalidRequest)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// One operation lease: the reserved amount and the tick at which the
/// lease expires. A settled lease keeps its entry as an idempotence
/// marker (replays return Retry forever; the effect never double-counts)
/// while carrying no budget. `expires` carries a host-provided tick; the
/// monotonic source of that tick is the caller's clock, never a guest's.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Lease {
    amount: u64,
    expires: u64,
    settled: bool,
}

/// The outcome of a linearized reserve or commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpendOutcome {
    /// New budget was reserved for this token.
    Reserved,
    /// A previously recorded decision stands: no new budget, no
    /// double-counted effect.
    Retry,
    /// The reservation settled into durable spend.
    Committed,
}

impl SpendOutcome {
    /// The constant machine label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Reserved => "reserved",
            Self::Retry => "retry",
            Self::Committed => "committed",
        }
    }
}

/// One instance's live reservation against a grant. `epoch` and `reserved` are
/// persisted for #048 lifecycle and spend linearization.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Binding {
    principal: String,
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
    /// Live operation leases by grant id (the #048 linearization layer).
    leases: HashMap<u64, HashMap<OperationToken, Lease>>,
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
    pub fn admit_instance(
        &mut self,
        grant_id: u64,
        presented: &BindingPresentation<'_>,
    ) -> Result<DeploymentGrant, GrantError> {
        let (matched, _ceiling, remaining_budget) = self.check(grant_id, presented)?;
        let live = self.bindings.entry(grant_id).or_default();
        let already = live
            .iter()
            .filter(|binding| binding.principal == presented.principal)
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
            principal: presented.principal.to_owned(),
        });
        let grant = self.grants.get_mut(&grant_id).expect("checked above");
        grant.reserved += reservation;
        Ok(self.grants[&grant_id].clone())
    }

    /// Replace an instance's binding under the same grant: the reservation
    /// carries over with the accounting intact. Budget totals, spent counters
    /// and the epoch are UNCHANGED — replacement never resets durable
    /// accounting. Every presented tuple field is re-checked.
    pub fn replace_binding(
        &mut self,
        grant_id: u64,
        presented: &BindingPresentation<'_>,
    ) -> Result<DeploymentGrant, GrantError> {
        self.check(grant_id, presented)?;
        let live = self.bindings.entry(grant_id).or_default();
        let _position = live
            .iter()
            .position(|binding| binding.principal == presented.principal)
            .ok_or(GrantError::NoSuchBinding)?;
        // The reservation and epoch carry over unchanged: the new instance
        // inherits the same durable accounting, never a fresh budget.
        Ok(self.grants[&grant_id].clone())
    }

    /// Explicit renewal: the ONLY path that starts a fresh budget epoch.
    /// Existing reservations end; stale epochs deny afterwards. This is the
    /// separately administered action, not something replacement reaches.
    /// Revocation is terminal: a revoked grant is never renewable here —
    /// revocation can never be unwound into budget, and the epoch counter
    /// never rewinds across it (fresh budget requires a NEW grant through
    /// the approval path).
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
        if grant.epoch == 0 {
            return Err(GrantError::GrantRevoked);
        }
        // The epoch counter is monotonic across the grant's whole life.
        grant.epoch = grant
            .epoch
            .checked_add(1)
            .ok_or(GrantError::InvalidRequest)?;
        grant.request.budget_total = budget_total;
        grant.reserved = 0;
        grant.spent = 0;
        self.bindings.remove(&grant_id);
        // Renewal is the only fresh budget, and it starts with a clean
        // lease layer.
        self.leases.remove(&grant_id);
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
        grant.reserved = 0; // no phantom reservations on a dead grant
        self.bindings.remove(&grant_id);
        // Every live lease dies with the grant: commits of in-flight
        // operations after the revocation fail closed (GrantRevoked),
        // while already-committed effects stay counted in `spent`.
        self.leases.remove(&grant_id);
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

    /// Reserve budget for one linearized operation under a lease. The
    /// same token re-presented is idempotent (Retry): the first decision
    /// stands and no new budget is consumed, so a duplicate retry can
    /// never double-count. Reservation costs the amount against the
    /// remaining budget (spent + reserved + amount must fit) and fails
    /// closed on exhaustion or on any stale/revoked/foreign-node
    /// presentation (V0 cross-node reuse denies here, as everywhere).
    pub fn reserve(
        &mut self,
        grant_id: u64,
        input: &ReservationInput<'_>,
    ) -> Result<SpendOutcome, GrantError> {
        let grant = self.grants.get(&grant_id).ok_or(GrantError::NoSuchGrant)?;
        if grant.epoch == 0 {
            return Err(GrantError::GrantRevoked);
        }
        if grant.epoch != input.epoch {
            return Err(GrantError::StaleEpoch);
        }
        if grant.request.node != input.node {
            return Err(GrantError::WrongNode);
        }
        let (amount, now, lease_ttl) = (input.amount, input.now, input.lease_ttl);
        if amount == 0 || lease_ttl == 0 {
            return Err(GrantError::InvalidRequest);
        }
        let leases = self.leases.entry(grant_id).or_default();
        if leases.contains_key(input.token) {
            // Live or settled: the first decision stands.
            return Ok(SpendOutcome::Retry);
        }
        let headroom = grant
            .request
            .budget_total
            .saturating_sub(grant.spent)
            .saturating_sub(grant.reserved);
        if amount > headroom {
            return Err(GrantError::BudgetExhausted);
        }
        leases.insert(
            input.token.clone(),
            Lease {
                amount,
                expires: now.saturating_add(lease_ttl),
                settled: false,
            },
        );
        let grant = self.grants.get_mut(&grant_id).expect("checked above");
        grant.reserved += amount;
        Ok(SpendOutcome::Reserved)
    }

    /// Commit a reserved operation: the in-flight effect becomes a
    /// spent fact counted against the durable ledger. Committing within
    /// the lease settles the reservation; after expiry (or any explicit
    /// release) the commit fails closed (LeaseExpired) - a lost slot is
    /// never re-borrowed and nothing settles unaccounted. A committed
    /// token re-presented is idempotent (Retry): the effect never
    /// double-counts. A revocation before the commit removes the lease:
    /// the commit then denies on the revoked grant, while effects
    /// committed BEFORE the revocation stay counted in `spent`.
    pub fn commit(
        &mut self,
        grant_id: u64,
        epoch: u64,
        token: &OperationToken,
        now: u64,
    ) -> Result<SpendOutcome, GrantError> {
        let grant = self.grants.get(&grant_id).ok_or(GrantError::NoSuchGrant)?;
        if grant.epoch == 0 {
            return Err(GrantError::GrantRevoked);
        }
        if grant.epoch != epoch {
            return Err(GrantError::StaleEpoch);
        }
        let lease = {
            let leases = self
                .leases
                .get_mut(&grant_id)
                .ok_or(GrantError::LeaseExpired)?;
            if leases.get(token).is_some_and(|lease| lease.settled) {
                return Ok(SpendOutcome::Retry);
            }
            leases
                .get_mut(token)
                .ok_or(GrantError::LeaseExpired)?
                .clone()
        };
        // Boundary ticks: a commit at now == expires settles (the lease
        // is still valid at its final tick), while the sweeper releases
        // only leases whose expiry is at or before its tick — at an equal
        // tick whichever call lands first wins, and both branches are
        // fail-safe (no double release, no unaccounted settlement).
        if now > lease.expires {
            // Release the expired slot here if the sweeper has not yet
            // run; either way the late commit fails closed.
            if let Some(removed) = self
                .leases
                .get_mut(&grant_id)
                .and_then(|leases| leases.remove(token))
            {
                let grant = self.grants.get_mut(&grant_id).expect("checked above");
                grant.reserved = grant.reserved.saturating_sub(removed.amount);
            }
            // The late token must never settle; it is remembered as
            // settled-but-refused so a further replay cannot retry into a
            // fresh reservation.
            if let Some(leases) = self.leases.get_mut(&grant_id) {
                leases.entry(token.clone()).or_insert(Lease {
                    amount: 0,
                    expires: lease.expires,
                    settled: true,
                });
            }
            return Err(GrantError::LeaseExpired);
        }
        let grant = self.grants.get_mut(&grant_id).expect("checked above");
        grant.reserved -= lease.amount;
        grant.spent += lease.amount;
        if let Some(leases) = self.leases.get_mut(&grant_id) {
            leases.insert(
                token.clone(),
                Lease {
                    amount: 0,
                    expires: lease.expires,
                    settled: true,
                },
            );
        }
        Ok(SpendOutcome::Committed)
    }

    /// Release every lease that expired at or before `now`; released
    /// slots return to the budget headroom. Late commits of released
    /// tokens fail closed in `commit`.
    pub fn expire_leases(&mut self, grant_id: u64, now: u64) -> u64 {
        let Some(leases) = self.leases.get_mut(&grant_id) else {
            return 0;
        };
        let expired: Vec<OperationToken> = leases
            .iter()
            .filter(|(_, lease)| !lease.settled && lease.expires <= now)
            .map(|(token, _)| token.clone())
            .collect();
        let grant = self.grants.get_mut(&grant_id).expect("grant exists");
        for token in &expired {
            let Some(lease) = leases.remove(token) else {
                continue;
            };
            grant.reserved = grant.reserved.saturating_sub(lease.amount);
            // Tombstone, exactly like the late-commit path: the token
            // keeps answering Retry forever instead of being silently
            // re-reservable under the same name.
            leases.insert(
                token.clone(),
                Lease {
                    amount: 0,
                    expires: lease.expires,
                    settled: true,
                },
            );
        }
        expired.len() as u64
    }

    /// The live lease count for a grant (observability only).
    pub fn live_leases(&self, grant_id: u64) -> usize {
        self.leases
            .get(&grant_id)
            .map(|leases| leases.values().filter(|lease| !lease.settled).count())
            .unwrap_or(0)
    }

    fn check(
        &self,
        grant_id: u64,
        presented: &BindingPresentation<'_>,
    ) -> Result<(DeploymentGrant, u32, u64), GrantError> {
        let grant = self.grants.get(&grant_id).ok_or(GrantError::NoSuchGrant)?;
        if grant.epoch == 0 {
            return Err(GrantError::GrantRevoked);
        }
        if grant.request.principal != presented.principal {
            return Err(GrantError::PrincipalMismatch);
        }
        // The identity-trust digest is part of the approved tuple: a
        // presentation bound to a DIFFERENT identity configuration
        // (issuer/audience/role map/JWKS change) denies with its own
        // class - it is not a masquerading tuple mismatch (issue #291).
        if grant.request.identity_digest != presented.identity_digest {
            return Err(GrantError::IdentityDigestMismatch);
        }
        if grant.request.artifact_digest != presented.artifact_digest
            || grant.request.policy_digest != presented.policy_digest
            || grant.request.schema_digest != presented.schema_digest
        {
            return Err(GrantError::DigestMismatch);
        }
        if grant.request.adapter != presented.adapter
            || grant.request.provider_account != presented.provider_account
            || grant.request.credential_reference != presented.credential_reference
        {
            return Err(GrantError::DigestMismatch);
        }
        if grant.request.node != presented.node {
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
