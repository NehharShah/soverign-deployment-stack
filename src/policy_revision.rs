#![forbid(unsafe_code)]
//! Operator-facing policy revision lifecycle: preview, independently
//! approved activation, revocation, rollback and drift reporting
//! (INV-001/004/005/006/007/011/012/014).
//!
//! This is a COMPOSITION layer over existing primitives, not a policy
//! language and not a separate control plane: previews are
//! `revisions::RevisionDiff`; the digest tuple and approval discipline
//! are the grant layer's; budget epochs are never touched here (only
//! the grant registry's own renewal path can renew a budget).
//!
//! Deny discipline (every class named, failing closed):
//! - **UnapprovedActivation / ApprovalReplay / ApprovalDigestMismatch**
//!   : the approval exists only where the operator recorded it, binds
//!   ONE digest tuple, and is single-use.
//! - **WideningNotReviewed**: an activation whose preview counts show
//!   widenings needs an approval recorded WITH the widening reviewed;
//!   a tightening needs no extra predicate.
//! - **AdapterDowngradeRefused**: the adapter identifier fails-closed
//!   unless it is an EXACT match or a forward (higher) version; an
//!   adapter exchange is what silently changes enforcement semantics,
//!   so a downgrade refuses by class.
//! - **UnorderedMappingRefused**: a resource retarget or an operation
//!   exchange is unorderable in the containment lattice (INV-011) - the
//!   activation refuses rather than importing a mapping no review can
//!   order.
//! - **Revoked**: revocation is terminal; no rollback resurrects it
//!   (the #48 discipline).
//!
//! In-flight effects: every in-flight request carries the activation
//! epoch and a lease horizon. An activation switch or a revocation
//! never retracts settled effects (committed external operations are
//! never claimed reversible - INV-014); in-flight requests settle
//! against THEIR OWN epoch until the horizon, then dead. The activation
//! record carries a DECLARED propagation accounting (switch tick and
//! fence horizon): bounded latency, never a delivery promise.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::grant::OperationToken;
use crate::revisions::RevisionCounts;

pub const MAX_FIELD_BYTES: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyRevisionError {
    /// No operator approval exists for this exact digest tuple.
    UnapprovedActivation,
    /// The approval nonce already committed (a replayed approval).
    ApprovalReplay,
    /// The presented digests differ from the approved tuple.
    ApprovalDigestMismatch,
    /// The preview counts show widenings and the approval was recorded
    /// without a widening review.
    WideningNotReviewed,
    /// The adapter identifier is an older version than the live one.
    AdapterDowngradeRefused,
    /// The activation carries an unorderable upstream mapping (a
    /// retarget or an operation exchange).
    UnorderedMappingRefused,
    /// The policy authority was revoked: terminal.
    Revoked,
    /// The presented activation fields are structurally unusable.
    MalformedRequest,
    /// The in-flight request's lease horizon passed.
    InFlightExpired,
    /// The in-flight request identity is unknown to this epoch.
    UnknownInFlight,
}

impl fmt::Display for PolicyRevisionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnapprovedActivation => {
                write!(
                    f,
                    "no operator approval exists for this exact semantic tuple"
                )
            }
            Self::ApprovalReplay => write!(f, "this approval nonce already committed"),
            Self::ApprovalDigestMismatch => {
                write!(
                    f,
                    "the presented digest tuple differs from the approved one"
                )
            }
            Self::WideningNotReviewed => write!(
                f,
                "the preview shows widenings and the approval was recorded without a widening review"
            ),
            Self::AdapterDowngradeRefused => {
                write!(
                    f,
                    "the adapter identifier is a downgrade; only exact or forward adapters activate"
                )
            }
            Self::UnorderedMappingRefused => write!(
                f,
                "the revision carries an unorderable upstream mapping; review it explicitly"
            ),
            Self::Revoked => write!(f, "the policy authority is revoked; this is terminal"),
            Self::MalformedRequest => write!(f, "the activation request is structurally unusable"),
            Self::InFlightExpired => write!(
                f,
                "the in-flight request's lease horizon passed; the effect is denied, never re-activated"
            ),
            Self::UnknownInFlight => write!(f, "the in-flight request is unknown to this policy"),
        }
    }
}

impl std::error::Error for PolicyRevisionError {}

fn bounded_printable(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_FIELD_BYTES
        && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

/// The exact semantic tuple an approval binds and an activation
/// presents. Equality is field-for-field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SemanticDigests {
    manifest: String,
    policy: String,
    schema: String,
    adapter: String,
    identity: String,
}

impl SemanticDigests {
    pub fn new(
        manifest: &str,
        policy: &str,
        schema: &str,
        adapter: &str,
        identity: &str,
    ) -> Result<Self, PolicyRevisionError> {
        let fields = [manifest, policy, schema, adapter, identity];
        if !fields.iter().all(|field| bounded_printable(field)) {
            return Err(PolicyRevisionError::MalformedRequest);
        }
        Ok(Self {
            manifest: manifest.to_owned(),
            policy: policy.to_owned(),
            schema: schema.to_owned(),
            adapter: adapter.to_owned(),
            identity: identity.to_owned(),
        })
    }

    fn fields(&self) -> [&str; 5] {
        [
            &self.manifest,
            &self.policy,
            &self.schema,
            &self.adapter,
            &self.identity,
        ]
    }

    /// The adapter identifier (bounded printable "name-major.minor").
    pub fn adapter(&self) -> &str {
        &self.adapter
    }

    /// The exact manifest digest the tuple pins.
    pub fn manifest(&self) -> &str {
        &self.manifest
    }

    /// Forward-compatible adapter movement: exact match or a strictly
    /// higher "major.minor". Anything that parses as a LOWER version, or
    /// does not parse at all, refuses as a downgrade (fail-closed).
    fn adapter_forward_or_equal(&self, previous: &Self) -> bool {
        fn parse(value: &str) -> Option<(&str, u64, u64)> {
            let (_, version) = value.rsplit_once('-')?;
            let (major, minor) = version.split_once('.')?;
            Some((
                // the adapter NAME before its final '-' segment
                value.split('-').next()?,
                major.parse().ok()?,
                minor.parse().ok()?,
            ))
        }
        match (parse(&self.adapter), parse(&previous.adapter)) {
            (Some((cn, cm, cminor)), Some((pn, pm, pminor))) => {
                // Cross-NAME exchange is exactly the silent
                // enforcement-engine swap - refuse it as a downgrade.
                cn == pn && (cm, cminor) >= (pm, pminor)
            }
            (None, _) | (_, None) => self.adapter == previous.adapter,
        }
    }

    /// The one-line identity of the tuple for evidence records.
    pub fn evidence_line(&self) -> String {
        format!(
            "manifest={} policy={} schema={} adapter={} identity={}",
            self.manifest, self.policy, self.schema, self.adapter, self.identity
        )
    }
}

// The escalation ladder: widenings need an explicitly widening review;
// unordered mappings cannot be approved into THIS gate at all.
pub struct ActivationRequest {
    digests: SemanticDigests,
    approval: OperationToken,
}

impl ActivationRequest {
    pub fn present(digests: SemanticDigests, approval: OperationToken) -> Self {
        Self { digests, approval }
    }
}

/// One settled activation (an epoch of policy semantics).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Activated {
    epoch: u64,
    tick: u64,
    fence: u64,
    evidence: String,
}

impl Activated {
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The DECLARED propagation accounting: the activation takes effect
    /// at `switch_tick`, in-flight requests of previous epochs settle
    /// until `fence_horizon`, then dead. A DECLARED record, never a
    /// delivery promise (INV-014).
    pub fn propagation(&self) -> (u64, u64) {
        (self.tick, self.fence)
    }

    /// The evidence line: what was activated, honestly labeled.
    pub fn record(&self) -> String {
        self.evidence.clone()
    }
}

/// An in-flight request against one activation epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InFlightToken {
    epoch: u64,
    id: String,
    expiry: u64,
}

impl InFlightToken {
    /// The activation epoch the in-flight request was born under.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The lease horizon the request settles within.
    pub fn expiry(&self) -> u64 {
        self.expiry
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InFlightOutcome {
    Settled { epoch: u64 },
    Expired,
    DeniedRevoked,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ActivationRecord {
    epoch: u64,
    digests: SemanticDigests,
    tick: u64,
    fence: u64,
}

/// The gate. Deliberately NOT Clone: the replay set must never fork.
#[derive(Debug)]
pub struct PolicyRevisionGate {
    workload: String,
    approvals: BTreeMap<String, (SemanticDigests, RevisionCounts, bool)>,
    committed: BTreeSet<String>,
    records: BTreeMap<u64, ActivationRecord>,
    current: Option<u64>,
    next_epoch: u64,
    revoked: bool,
}

impl PolicyRevisionGate {
    pub fn new(workload: &str) -> Result<Self, PolicyRevisionError> {
        if !bounded_printable(workload) {
            return Err(PolicyRevisionError::MalformedRequest);
        }
        Ok(Self {
            workload: workload.to_owned(),
            approvals: BTreeMap::new(),
            committed: BTreeSet::new(),
            records: BTreeMap::new(),
            current: None,
            next_epoch: 1,
            revoked: false,
        })
    }

    pub fn workload(&self) -> &str {
        &self.workload
    }

    /// The operator records an approval OUTSIDE the runtime for one
    /// exact digest tuple; `widening_reviewed` says the operator
    /// reviewed the preview's widening deltas.
    /// The operator records an approval OUTSIDE the runtime for one
    /// exact digest tuple, together with the PREVIEW COUNTS of the
    /// revision the operator actually reviewed. The counts live at the
    /// approval - the same operator-side trust boundary the grant
    /// approvals use - and the activation uses the RECORDED counts, so
    /// an activation path can never sweep a wider revision through by
    /// supplying fresh, more convenient numbers.
    pub fn approve(
        &mut self,
        digests: SemanticDigests,
        approval: OperationToken,
        counts: RevisionCounts,
        widening_reviewed: bool,
    ) -> Result<(), PolicyRevisionError> {
        if !self.committed.insert(approval.as_str().to_owned()) {
            return Err(PolicyRevisionError::ApprovalReplay);
        }
        self.approvals.insert(
            approval.as_str().to_owned(),
            (digests, counts, widening_reviewed),
        );
        Ok(())
    }

    /// Activate an approved semantic tuple as a fresh epoch. The
    /// widening and unordered predicates are the OPERATOR's review
    /// duty carried by the approval record; the deny classes all fail
    /// closed. The fence gives the new epoch's propagation horizon.
    pub fn activate(
        &mut self,
        request: ActivationRequest,
        now: u64,
        fencing_ttl: u64,
    ) -> Result<Activated, PolicyRevisionError> {
        if self.revoked {
            return Err(PolicyRevisionError::Revoked);
        }
        let presentation = &request.digests;
        if presentation
            .fields()
            .iter()
            .any(|field| !bounded_printable(field))
        {
            return Err(PolicyRevisionError::MalformedRequest);
        }
        if !self.committed.contains(request.approval.as_str()) {
            return Err(PolicyRevisionError::UnapprovedActivation);
        }
        let (approved, counts, widening_reviewed) = self
            .approvals
            .get(request.approval.as_str())
            .cloned()
            .ok_or(PolicyRevisionError::UnapprovedActivation)?;
        if &approved != presentation {
            return Err(PolicyRevisionError::ApprovalDigestMismatch);
        }
        // The predicates read the approval's RECORDED preview counts -
        // never fresh numbers this call brought with it.
        if counts.unordered > 0 {
            return Err(PolicyRevisionError::UnorderedMappingRefused);
        }
        if counts.widenings > 0 && !widening_reviewed {
            return Err(PolicyRevisionError::WideningNotReviewed);
        }
        if let Some(current_epoch) = self.current {
            let live = &self.records[&current_epoch].digests;
            if !presentation.adapter_forward_or_equal(live) {
                return Err(PolicyRevisionError::AdapterDowngradeRefused);
            }
        }
        // Consume the approval: single-use.
        self.approvals.remove(request.approval.as_str());
        let epoch = self.next_epoch;
        self.next_epoch += 1;
        let fence = now.saturating_add(fencing_ttl);
        self.records.insert(
            epoch,
            ActivationRecord {
                epoch,
                digests: presentation.clone(),
                tick: now,
                fence,
            },
        );
        self.current = Some(epoch);
        Ok(Activated {
            epoch,
            tick: now,
            fence,
            evidence: format!(
                "status: DECLARED\nactivation: epoch {} at tick {}\nfence horizon: {}\nsemantic: {}\ncoverage: approval-bound; accounting never reset; committed external effects never claimed reversible\n",
                epoch,
                now,
                fence,
                presentation.evidence_line()
            ),
        })
    }

    /// The live epoch's manifest digest (what handlers are expected to
    /// be serving) - the drift comparison's LEFT side.
    pub fn active_digest_pair(&self) -> Option<(u64, &str)> {
        let epoch = self.current?;
        Some((epoch, &self.records[&epoch].digests.manifest))
    }

    /// Drift report: the presented digest against what the gate knows
    /// is active. A mismatch NAMES the drift; it never silently
    /// converges and never re-approves itself (the #292 semantics).
    pub fn drift_check(&self, observed: &str) -> Result<String, PolicyRevisionError> {
        let (epoch, active) = self
            .active_digest_pair()
            .ok_or(PolicyRevisionError::Revoked)?;
        if active == observed {
            Ok(format!("health: FRESH epoch {}", epoch))
        } else {
            Ok(format!(
                "health: FAILED-DRIFT epoch {} active={} observed={}",
                epoch, active, observed
            ))
        }
    }

    /// Rollback: a NEW activation of a PREVIOUS epoch's exact tuple.
    /// Nothing special exists here BY DESIGN - the rollback is an
    /// activation, so it needs its own approval, its own widening/
    /// unordered predicates, is forbidden through `Revoked`, and never
    /// resets any accounting. The mirror of a forward move, not a new
    /// power.
    pub fn rollback_epoch(&self, earlier_epoch: u64) -> Option<SemanticDigests> {
        self.records
            .get(&earlier_epoch)
            .map(|record| record.digests.clone())
    }

    /// Revocation: terminal. In-flight requests of every epoch die at
    /// their horizons; no later activation is possible.
    pub fn revoke(&mut self) {
        self.revoked = true;
        self.current = None;
    }

    pub fn is_revoked(&self) -> bool {
        self.revoked
    }

    /// An in-flight request is born against the CURRENT epoch with a
    /// lease horizon; after a switch or revocation it still settles
    /// against ITS OWN epoch until the horizon, then dead.
    pub fn begin_in_flight(
        &self,
        id: &str,
        now: u64,
        lease_ttl: u64,
    ) -> Result<InFlightToken, PolicyRevisionError> {
        if !bounded_printable(id) {
            return Err(PolicyRevisionError::MalformedRequest);
        }
        let epoch = self
            .active_digest_pair()
            .map(|(epoch, _)| epoch)
            .ok_or(PolicyRevisionError::Revoked)?;
        Ok(InFlightToken {
            epoch,
            id: id.to_owned(),
            expiry: now.saturating_add(lease_ttl),
        })
    }

    /// Settle an in-flight effect. The request carries its epoch: a
    /// policy switch does NOT reset or re-target it; anything settling
    /// beyond the fence horizon for a switched epoch denies (its
    /// effect was never granted again). After revocation: denied.
    pub fn settle_in_flight(
        &self,
        token: &InFlightToken,
        now: u64,
    ) -> Result<InFlightOutcome, PolicyRevisionError> {
        if self.revoked {
            return Ok(InFlightOutcome::DeniedRevoked);
        }
        if !self.records.contains_key(&token.epoch) {
            return Err(PolicyRevisionError::UnknownInFlight);
        }
        let horizon = self.records[&token.epoch].fence;
        if now > token.expiry || (token.epoch != self.current.unwrap() && now > horizon) {
            return Ok(InFlightOutcome::Expired);
        }
        Ok(InFlightOutcome::Settled { epoch: token.epoch })
    }
}
