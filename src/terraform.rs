#![forbid(unsafe_code)]
//! Terraform provider V0 over the canonical deployment API
//! (INV-001/005/006/007/011/012/014).
//!
//! Familiar planning and drift management WITHOUT an alternative
//! approval or authority path (per docs/enterprise/integrations.md P0
//! Terraform row: no grant from state or plan alone; reject
//! unapproved drift/change; the provider is an API client, never a
//! guest component).
//!
//! - **The plan proposes; the independent approval disposes.** An
//!   apply requires the change's content digest to be recorded by
//!   `approve` FIRST (`ChangeNotApprovedDenied`); any tuple change is
//!   a new digest and needs a fresh approval — reviews are not
//!   amendable (the #61 rule). V0 TRUST MODEL, stated plainly:
//!   independence is out-of-process convention — the gate in this
//!   type is exact-digest set membership, approvals are not consumed
//!   (an approval funds re-apply of the same content, with
//!   caller-supplied canonical ordinals), and the approver is outside
//!   this crate.
//! - **No silent broadening.** The change digest covers the replica
//!   ceiling and provider mapping: a plan presenting content beyond
//!   what an approval bound is a DIFFERENT plan and refuses; nothing
//!   in state or plan can mint or extend an approval.
//! - **State carries credentials never.** The applied state records
//!   the change digest, the admission ordinal and the bound
//!   digests — there is no credential field to leak (compile-fail
//!   gate).
//! - **Drift is named and PERSISTED, never converged silently.**
//!   `refresh` compares the recorded digest against the current
//!   canonical digest and MARKS the affected records FAILED-DRIFT
//!   (the record status is the classification, INV-014); drift is
//!   reported, not enforced as an apply gate — the cure is a
//!   conforming re-apply under the existing digest approval, and no
//!   auto-converge surface exists.
//! - **Destroy is scoped**: only an approved DESTROY digest destroys
//!   the recorded change.
//! - **Honest records** (INV-014).
//!
//! INV-015: canonical-API client semantics; no vendor SDK.

use std::collections::BTreeSet;

use sha2::{Digest as _, Sha256};

pub const MAX_TARGET_BYTES: usize = 128;
/// The one status an applied record can carry (INV-014).
pub const APPLIED_STATUS: &str = "APPLIED";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TerraformError {
    /// The plan was never approved: an alternative approval path does
    /// not exist.
    ChangeNotApprovedDenied,
    /// The destroy was never approved.
    DestroyNotApprovedDenied,
    /// A plan/state surface was malformed.
    MalformedSurface,
}

impl std::fmt::Display for TerraformError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ChangeNotApprovedDenied => {
                write!(
                    f,
                    "no independent approval covers this change; plan alone grants nothing"
                )
            }
            Self::DestroyNotApprovedDenied => {
                write!(f, "no independent approval covers this destroy")
            }
            Self::MalformedSurface => write!(f, "the provider surface carries unusable content"),
        }
    }
}

impl std::error::Error for TerraformError {}

fn bounded_printable(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_TARGET_BYTES
        && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

/// The proposed change kind (the canonical API's deployment/policy/
/// node vocabulary).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeKind {
    Deploy,
    Policy,
    Node,
}

impl ChangeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deploy => "deploy",
            Self::Policy => "policy",
            Self::Node => "node",
        }
    }
}

/// The proposed target state: kind, target, the bound tuple digests
/// and the replica bound. Private fields; no credential-bearing or
/// malformed plan can exist:
/// ```compile_fail
/// use sovereign::terraform::PlannedChange;
/// fn forge() {
///     let plan = PlannedChange {
///         change_digest: String::new(),
///     };
///     let _ = plan;
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedChange {
    kind: ChangeKind,
    target: String,
    artifact_digest: String,
    policy_digest: String,
    replica_bound: u32,
    provider_account: String,
    change_digest: String,
}

impl PlannedChange {
    /// Plan a change: the content digest covers kind, target, the
    /// bound digests, replica bound and provider mapping — any tuple
    /// change is a different plan.
    pub fn plan(
        kind: ChangeKind,
        target: &str,
        artifact_digest: &str,
        policy_digest: &str,
        replica_bound: u32,
        provider_account: &str,
    ) -> Result<Self, TerraformError> {
        if !bounded_printable(target)
            || !bounded_printable(artifact_digest)
            || !bounded_printable(policy_digest)
            || !bounded_printable(provider_account)
            || replica_bound == 0
        {
            return Err(TerraformError::MalformedSurface);
        }
        let mut hasher = Sha256::new();
        hasher.update(kind.as_str().as_bytes());
        hasher.update(b"|");
        hasher.update(format!("{}:{}|", target.len(), target).as_bytes());
        hasher.update(format!("{}:{}|", artifact_digest.len(), artifact_digest).as_bytes());
        hasher.update(format!("{}:{}|", policy_digest.len(), policy_digest).as_bytes());
        hasher.update(replica_bound.to_string().as_bytes());
        hasher.update(b"|");
        hasher.update(format!("{}:{}|", provider_account.len(), provider_account).as_bytes());
        Ok(Self {
            kind,
            target: target.to_owned(),
            artifact_digest: artifact_digest.to_owned(),
            policy_digest: policy_digest.to_owned(),
            replica_bound,
            provider_account: provider_account.to_owned(),
            change_digest: hex(&hasher.finalize()),
        })
    }

    /// The change kind.
    pub fn kind(&self) -> ChangeKind {
        self.kind
    }

    /// The change target.
    pub fn target(&self) -> &str {
        &self.target
    }

    /// The bound artifact digest.
    pub fn artifact_digest(&self) -> &str {
        &self.artifact_digest
    }

    /// The bound policy digest.
    pub fn policy_digest(&self) -> &str {
        &self.policy_digest
    }

    /// The planned replica bound.
    pub fn replica_bound(&self) -> u32 {
        self.replica_bound
    }

    /// The planned provider mapping.
    pub fn provider_account(&self) -> &str {
        &self.provider_account
    }

    /// The content digest (the identity the INDEPENDENT approval binds).
    pub fn change_digest(&self) -> &str {
        &self.change_digest
    }
}

/// The approval digest an INDEPENDENT approver recorded (canonical API
/// approval shape; text drawn from the approval ledger surfaces).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalDigest(String);

impl ApprovalDigest {
    pub fn new(value: &str) -> Result<Self, TerraformError> {
        if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(TerraformError::MalformedSurface);
        }
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The applied state record: digests and ordinals ONLY — no
/// credential field exists in this type at all:
/// ```compile_fail
/// use sovereign::terraform::AppliedState;
/// fn steal() -> Result<(), Box<dyn std::error::Error>> {
///     let mut state: Box<AppliedState> = Box::new(AppliedState {
///         change_digest: String::new(),
///         ordinal: 0,
///         artifact_digest: String::new(),
///         policy_digest: String::new(),
///         status: "x".to_string(),
///     });
///     state.broker_credential = Some("vault://x".to_string()); // no such field
///     Ok(())
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppliedState {
    change_digest: String,
    target: String,
    ordinal: u64,
    artifact_digest: String,
    policy_digest: String,
    status: String,
}

impl AppliedState {
    /// The change digest this record applied.
    pub fn change_digest(&self) -> &str {
        &self.change_digest
    }

    /// The target the record was applied against (refresh comparisons
    /// NAME the target they were compared for).
    pub fn target(&self) -> &str {
        &self.target
    }

    /// The canonical-API admission ordinal recorded at apply time.
    pub fn ordinal(&self) -> u64 {
        self.ordinal
    }

    /// The bound artifact digest.
    pub fn artifact_digest(&self) -> &str {
        &self.artifact_digest
    }

    /// The bound policy digest.
    pub fn policy_digest(&self) -> &str {
        &self.policy_digest
    }

    /// The durable status line (APPLIED, or FAILED-DRIFT after a drifted
    /// refresh marked it; INV-014).
    pub fn status(&self) -> &str {
        &self.status
    }
}

/// The Terraform-facing surface over the canonical API.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct TerraformSurface {
    approved: BTreeSet<String>,
    destroy_approved: BTreeSet<String>,
    applied: Vec<AppliedState>,
}

impl TerraformSurface {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record an INDEPENDENT approval for a change digest (deploy/
    /// policy/node). The approver is outside this provider; nothing in
    /// a plan or state mints this record.
    pub fn approve(&mut self, approval: ApprovalDigest) {
        self.approved.insert(approval.as_str().to_owned());
    }

    /// Record an independent approval for a DESTROY of a change digest.
    pub fn approve_destroy(&mut self, approval: ApprovalDigest) {
        self.destroy_approved.insert(approval.as_str().to_owned());
    }

    /// Apply a plan: ONLY when an independent approval covers the
    /// change digest. The admission ordinal comes from the caller's
    /// canonical-API receipt (this layer records it, it does not invent
    /// authority).
    pub fn apply(
        &mut self,
        plan: &PlannedChange,
        canonical_ordinal: u64,
    ) -> Result<AppliedState, TerraformError> {
        if canonical_ordinal == 0 {
            return Err(TerraformError::MalformedSurface);
        }
        if !self.approved.contains(plan.change_digest()) {
            return Err(TerraformError::ChangeNotApprovedDenied);
        }
        let record = AppliedState {
            change_digest: plan.change_digest().to_owned(),
            target: plan.target().to_owned(),
            ordinal: canonical_ordinal,
            artifact_digest: plan.artifact_digest().to_owned(),
            policy_digest: plan.policy_digest().to_owned(),
            status: APPLIED_STATUS.to_owned(),
        };
        self.applied.push(record.clone());
        Ok(record)
    }

    /// Refresh: compare the recorded digest against the current
    /// canonical digest. `Some(canonical)` means the canonical API
    /// currently reports that content for this target; a mismatch (or
    /// an absent record) is DRIFT — named, never silently converged.
    /// Refresh: compare the recorded digest against the current
    /// canonical digest OF THE RECORDED TARGET (the comparison is this
    /// surface's own record; a foreign record is a malformed use), and
    /// MARK the affected records FAILED-DRIFT in place — the durable
    /// status carries the classification, not just the return value.
    pub fn refresh(
        &mut self,
        recorded: &AppliedState,
        current_canonical: Option<&str>,
    ) -> Result<DriftReport, TerraformError> {
        let known = self.applied.iter().any(|record| {
            record.change_digest == recorded.change_digest() && record.target == recorded.target()
        });
        if !known {
            return Err(TerraformError::MalformedSurface);
        }
        let drifted = match current_canonical {
            Some(canonical) => canonical != recorded.change_digest(),
            None => true,
        };
        if drifted {
            for record in &mut self.applied {
                if record.change_digest == recorded.change_digest()
                    && record.target == recorded.target()
                {
                    record.status = "FAILED-DRIFT".to_owned();
                }
            }
        }
        Ok(DriftReport {
            recorded_digest: recorded.change_digest.to_owned(),
            target: recorded.target.to_owned(),
            drifted,
        })
    }

    /// Destroy the applied records of a change digest: ONLY under an
    /// approved DESTROY of exactly that digest (a digest's records all
    /// carry the same content, so the removal is batch-by-digest, not
    /// per-ordinal).
    pub fn destroy(
        &mut self,
        recorded: &AppliedState,
        approval: &ApprovalDigest,
    ) -> Result<(), TerraformError> {
        if !self.destroy_approved.contains(approval.as_str())
            || approval.as_str() != recorded.change_digest()
        {
            return Err(TerraformError::DestroyNotApprovedDenied);
        }
        self.applied
            .retain(|record| record.change_digest != recorded.change_digest);
        Ok(())
    }

    /// The count of applied records.
    pub fn applied_count(&self) -> usize {
        self.applied.len()
    }
}

/// The drift report (named, never silent convergence).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriftReport {
    recorded_digest: String,
    target: String,
    drifted: bool,
}

impl DriftReport {
    /// Whether drift was detected.
    pub fn drifted(&self) -> bool {
        self.drifted
    }

    /// The recorded digest compared.
    pub fn recorded_digest(&self) -> &str {
        &self.recorded_digest
    }

    /// The target the comparison was made for.
    pub fn target(&self) -> &str {
        &self.target
    }

    /// The honest health line (INV-014).
    pub fn health(&self) -> &'static str {
        if self.drifted {
            "FAILED-DRIFT"
        } else {
            "FRESH"
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
