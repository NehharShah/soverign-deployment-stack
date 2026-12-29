#![forbid(unsafe_code)]
//! Single-node deploy admission for independently approved grants
//! (INV-001/005/006/007/011/012/014).
//!
//! The control plane submits a digest-bound deployment configuration to
//! ONE node; the node evaluates the submission against its OWN approval
//! records and re-checks every field. A malicious control plane cannot
//! silently broaden authority:
//!
//! - **The node's grant floor is its own registry.** Only grants that
//!   entered through the approval path exist here (`UnapprovedGrant`
//!   otherwise), the presented tuple must match the approved tuple
//!   field-for-field, and the artifact is a `oci::Digest` — a mutable
//!   tag is structurally inexpressible (`MutableTagRefused`).
//! - **No provider-mapping switch.** The submitted provider account is
//!   part of the tuple: a control plane that swaps the mapping after
//!   approval meets `ProviderMappingMismatch`, not a re-mapped grant.
//! - **Replica counts answer to the ceiling.** A submission asking for
//!   more than the approved ceiling refuses (`ReplicaOverCeiling`)
//!   before any accounting; live admissions share the ceiling through
//!   the registry (`ReplicaCeilingExhausted`).
//! - **Replays deny.** Every admission carries a validated nonce; a
//!   nonce that already committed refuses (`ReplayDenied`), and the
//!   replay set survives renewals and epoch changes.
//! - **Budgets are the grant's, not the submission's.** Admission
//!   reserves through the registry's durable accounting
//!   (`BudgetExhausted` fails closed); a submission carries no budget
//!   field at all, so it cannot fund itself.
//! - **Honest records.** An admission records what the node verified
//!   (identity to its own approval, ceiling, budget reservation); it
//!   never claims the workload runs or is isolated (INV-014).
//!
//! INV-015: nothing references any provider.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

use sha2::Digest as _;
use sha2::Sha256;

use crate::grant::{DeploymentGrant, GrantError, GrantRegistry, GrantRequest};
use crate::oci::Digest;

pub const MAX_FIELD_BYTES: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeployError {
    /// The submission names a grant the node's approval records do not
    /// hold.
    UnapprovedGrant,
    /// The submission targets a node the grant was not approved for.
    WrongNode,
    /// The artifact reference is a mutable tag, not a digest.
    MutableTagRefused,
    /// The presented tuple differs from the approved grant.
    DigestMismatch,
    /// The submission switched the provider mapping after approval.
    ProviderMappingMismatch,
    /// The submitted identity-trust digest differs from the approved
    /// grant's identity configuration.
    IdentityTrustMismatch,
    /// The requested replica count exceeds the approved ceiling.
    ReplicaOverCeiling,
    /// Live admissions already exhausted the approved ceiling.
    ReplicaCeilingExhausted,
    /// The grant's durable budget cannot cover the admission.
    BudgetExhausted,
    /// The admission nonce already committed: replay denied.
    ReplayDenied,
    /// The grant was revoked.
    GrantRevoked,
    /// The submission is structurally unusable.
    MalformedSubmission,
}

impl fmt::Display for DeployError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnapprovedGrant => {
                write!(f, "no approval for this grant exists in the node's records")
            }
            Self::WrongNode => write!(
                f,
                "the submission targets a node the grant was not approved for"
            ),
            Self::MutableTagRefused => write!(
                f,
                "the artifact reference is a mutable tag; only digests deploy"
            ),
            Self::DigestMismatch => {
                write!(
                    f,
                    "the presented configuration differs from the approved grant"
                )
            }
            Self::ProviderMappingMismatch => {
                write!(f, "the provider mapping was changed after approval")
            }
            Self::IdentityTrustMismatch => write!(
                f,
                "the identity configuration differs from the approved grant's"
            ),
            Self::ReplicaOverCeiling => write!(
                f,
                "the requested replica count exceeds the approved ceiling"
            ),
            Self::ReplicaCeilingExhausted => {
                write!(f, "live admissions exhausted the approved replica ceiling")
            }
            Self::BudgetExhausted => {
                write!(f, "the approved durable budget cannot cover the admission")
            }
            Self::ReplayDenied => write!(f, "this admission already committed; replay denied"),
            Self::GrantRevoked => write!(f, "the grant is revoked"),
            Self::MalformedSubmission => write!(f, "the submission is structurally unusable"),
        }
    }
}

impl Error for DeployError {}

fn printable_bounded(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_FIELD_BYTES
        && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

/// The admission nonce: opaquely validated at construction by the grant
/// layer's token type; the gate treats it as unforgeable presentation
/// identity for replay detection.
pub type AdmissionNonce = crate::grant::OperationToken;

/// The digest-bound deployment configuration the control plane submits.
/// Private fields; no malformed or tag-referencing submission can
/// exist:
/// ```compile_fail
/// use sovereign::deploy::DeploySubmission;
/// fn forge() {
///     let submission = DeploySubmission {
///         grant_id: 1,
///     };
///     let _ = submission;
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeploySubmission {
    grant_id: u64,
    principal: String,
    identity_digest: String,
    artifact: Digest,
    policy_digest: String,
    schema_digest: String,
    adapter: String,
    provider_account: String,
    credential_reference: String,
    node: String,
    replicas: u32,
    nonce: AdmissionNonce,
    submission_digest: String,
}

impl DeploySubmission {
    /// Validate a deployment submission: every presented field bounded
    /// printable text, replicas at least one, and the artifact parsed
    /// as a canonical digest — a scheme-bearing non-digest (a mutable
    /// tag) refuses as `MutableTagRefused`; other malformed artifact
    /// references refuse as `MalformedSubmission`.
    #[allow(clippy::too_many_arguments)]
    pub fn submit(
        grant_id: u64,
        principal: &str,
        identity_digest: &str,
        artifact: &str,
        policy_digest: &str,
        schema_digest: &str,
        adapter: &str,
        provider_account: &str,
        credential_reference: &str,
        node: &str,
        replicas: u32,
        nonce: AdmissionNonce,
    ) -> Result<Self, DeployError> {
        let fields = [
            principal,
            identity_digest,
            policy_digest,
            schema_digest,
            adapter,
            provider_account,
            credential_reference,
            node,
        ];
        if !fields.iter().all(|field| printable_bounded(field)) {
            return Err(DeployError::MalformedSubmission);
        }
        if replicas == 0 {
            return Err(DeployError::MalformedSubmission);
        }
        let artifact = match Digest::parse(artifact) {
            Ok(digest) => digest,
            Err(_) => {
                // A `name:tag` reference (a scheme separator that is
                // not the digest algorithm) rides the mutable-tag
                // class; a bare string or a malformed digest content is
                // a malformed submission, not a tag.
                if artifact.contains(':') && !artifact.starts_with("sha256:") {
                    return Err(DeployError::MutableTagRefused);
                }
                return Err(DeployError::MalformedSubmission);
            }
        };
        // The submission digest: canonical sha256 over the presented
        // fields (the identity an auditor can re-check against the
        // node's record).
        let mut bytes = Vec::new();
        bytes.extend_from_slice(grant_id.to_le_bytes().as_slice());
        for field in fields {
            bytes.extend_from_slice(b"field ");
            bytes.extend_from_slice(field.as_bytes());
            bytes.push(b'\n');
        }
        bytes.extend_from_slice(artifact.digest_string().as_bytes());
        bytes.extend_from_slice(replicas.to_le_bytes().as_slice());
        bytes.extend_from_slice(nonce.as_str().as_bytes());
        let submission_digest = hex(Sha256::digest(&bytes).as_slice());
        Ok(Self {
            grant_id,
            principal: principal.to_owned(),
            identity_digest: identity_digest.to_owned(),
            artifact,
            policy_digest: policy_digest.to_owned(),
            schema_digest: schema_digest.to_owned(),
            adapter: adapter.to_owned(),
            provider_account: provider_account.to_owned(),
            credential_reference: credential_reference.to_owned(),
            node: node.to_owned(),
            replicas,
            nonce,
            submission_digest,
        })
    }

    /// The digest over the presented configuration.
    pub fn submission_digest(&self) -> &str {
        &self.submission_digest
    }

    /// The artifact as a canonical digest.
    pub fn artifact(&self) -> &Digest {
        &self.artifact
    }

    /// The node this submission targets.
    pub fn node(&self) -> &str {
        &self.node
    }

    /// The requested replica count.
    pub fn replicas(&self) -> u32 {
        self.replicas
    }

    /// The admission nonce.
    pub fn nonce(&self) -> &AdmissionNonce {
        &self.nonce
    }

    /// The grant this submission claims authority from.
    pub fn grant_id(&self) -> u64 {
        self.grant_id
    }

    /// The submitted identity-trust digest.
    pub fn identity_digest(&self) -> &str {
        &self.identity_digest
    }
}

/// The node-side deploy gate: its own node identity, its own approval
/// records, its own replay set. Nothing but `approve` writes the grant
/// floor. Deliberately NOT `Clone`: a gate is one node's identity and
/// one replay history — forking the instance would fork the replay
/// set, so the type does not offer it.
#[derive(Debug, PartialEq, Eq)]
pub struct NodeDeployGate {
    node_id: String,
    registry: GrantRegistry,
    committed: BTreeSet<String>,
    admitted: u64,
}

impl NodeDeployGate {
    /// A gate for one node.
    pub fn new(node_id: &str) -> Result<Self, DeployError> {
        if !printable_bounded(node_id) {
            return Err(DeployError::MalformedSubmission);
        }
        Ok(Self {
            node_id: node_id.to_owned(),
            registry: GrantRegistry::new(),
            committed: BTreeSet::new(),
            admitted: 0,
        })
    }

    /// The node identity.
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    /// The approval path: the node's records grow ONLY here, through
    /// the grant registry's approval. The control plane has no write.
    pub fn approve(&mut self, request: GrantRequest) -> DeploymentGrant {
        let grant = self.registry.approve(request);
        // A grant approved for another node is recorded but can never
        // admit here: the node check below refuses, regardless of what
        // the control plane submits.
        grant
    }

    /// The count of committed admissions this node performed.
    pub fn admitted_count(&self) -> u64 {
        self.admitted
    }

    /// The renewal administration path: the ONLY fresh budget epoch,
    /// delegated to the registry (revocation stays terminal there).
    pub fn renew(
        &mut self,
        grant_id: u64,
        budget_total: u64,
    ) -> Result<DeploymentGrant, DeployError> {
        self.registry
            .renew(grant_id, budget_total)
            .map_err(map_registry_error)
    }

    /// The revocation administration path (terminal).
    pub fn revoke(&mut self, grant_id: u64) -> Result<(), DeployError> {
        self.registry.revoke(grant_id).map_err(map_registry_error)
    }

    /// The replacement path: re-bind the SAME principals to a new
    /// instance generation of the grant. Delegated whole to the
    /// registry, whose contract is already the issue's requirement:
    /// the durable reservation, budget totals and epoch carry over
    /// UNCHANGED (replacement never resets accounting), and every
    /// presented tuple field is re-checked. A control plane could have
    /// sent a fresh admission to fake a replacement; the fresh nonce
    /// would still consume the same ceiling slot and re-serve the same
    /// tuple — this path is the explicit, non-inflating composition.
    pub fn replace(
        &mut self,
        grant_id: u64,
        presented: &crate::grant::BindingPresentation<'_>,
    ) -> Result<DeploymentGrant, DeployError> {
        self.registry
            .replace_binding(grant_id, presented)
            .map_err(map_registry_error)
    }

    /// The approved grant snapshot, read-only.
    pub fn grant(&self, grant_id: u64) -> Result<DeploymentGrant, DeployError> {
        self.registry.grant(grant_id).map_err(map_registry_error)
    }

    /// Admit a submitted deployment against the node's own approval
    /// records. The submission never writes anything: identity, ceiling
    /// and budget all re-derive from the approved grant.
    pub fn admit(&mut self, submission: DeploySubmission) -> Result<AdmittedDeploy, DeployError> {
        // Replay first: a nonce that already committed denies, whatever
        // the rest of the submission says.
        if !self.committed.insert(submission.nonce.as_str().to_owned()) {
            return Err(DeployError::ReplayDenied);
        }
        // The node check BEFORE anything else in the tuple.
        if submission.node != self.node_id {
            self.committed.remove(submission.nonce.as_str());
            return Err(DeployError::WrongNode);
        }
        // The grant must exist in THIS node's approval records.
        let grant = self.registry.grant(submission.grant_id).map_err(|error| {
            self.committed.remove(submission.nonce.as_str());
            match error {
                GrantError::NoSuchGrant => DeployError::UnapprovedGrant,
                other => map_registry_error(other),
            }
        })?;
        // Revocation is terminal BEFORE the tuple re-check.
        if grant.epoch() == 0 {
            self.committed.remove(submission.nonce.as_str());
            return Err(DeployError::GrantRevoked);
        }
        // The requested replica count answers to the approved ceiling
        // before any accounting (a count request cannot silently
        // broaden).
        if submission.replicas > grant.replica_ceiling() {
            self.committed.remove(submission.nonce.as_str());
            return Err(DeployError::ReplicaOverCeiling);
        }
        // The controller (this gate) presents the tuple for registry
        // re-check, but the PROVIDER mapping is surfaced separately: a
        // switched mapping is the control-plane inflation case.
        if submission.provider_account != grant.provider_account() {
            self.committed.remove(submission.nonce.as_str());
            return Err(DeployError::ProviderMappingMismatch);
        }
        // The identity configuration is part of the tuple: a submission
        // bound to a changed IdP/JWKS configuration denies with its own
        // class (issue #291) - the approved grant's identity digest is
        // the node's record, the submission only presents it.
        if submission.identity_digest != grant.identity_digest() {
            self.committed.remove(submission.nonce.as_str());
            return Err(DeployError::IdentityTrustMismatch);
        }
        // Full re-check through the registry: every tuple field, live
        // ceiling and the durable budget (reservation accounting).
        let admitted = self
            .registry
            .admit_instance(
                submission.grant_id,
                &crate::grant::BindingPresentation {
                    principal: &submission.principal,
                    identity_digest: &submission.identity_digest,
                    artifact_digest: &submission.artifact.digest_string(),
                    policy_digest: &submission.policy_digest,
                    schema_digest: &submission.schema_digest,
                    adapter: &submission.adapter,
                    provider_account: &submission.provider_account,
                    credential_reference: &submission.credential_reference,
                    node: &submission.node,
                },
            )
            .map_err(|error| {
                self.committed.remove(submission.nonce.as_str());
                map_registry_error(error)
            })?;
        self.admitted += 1;
        // The record carries the ledger's OWN accounting: one instance
        // binding was reserved for the grant's principal. The requested
        // count stays a requested count (the fresh-review MEDIUM fix —
        // the record and the accounting are the same fact, not two).
        let reserved = self
            .registry
            .grant(submission.grant_id)
            .map_err(map_registry_error)?;
        Ok(AdmittedDeploy {
            grant_id: admitted.grant_id(),
            epoch: admitted.epoch(),
            artifact: submission.artifact.clone(),
            requested_replicas: submission.replicas,
            ledger_reservation: reserved.budget_reserved(),
            nonce_value: submission.nonce.as_str().to_owned(),
            submission_digest: submission.submission_digest.clone(),
            identity_digest_value: submission.identity_digest.clone(),
            principal_value: submission.principal.clone(),
        })
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn map_registry_error(error: GrantError) -> DeployError {
    match error {
        GrantError::NoSuchGrant => DeployError::UnapprovedGrant,
        GrantError::WrongNode => DeployError::WrongNode,
        GrantError::DigestMismatch | GrantError::PrincipalMismatch => DeployError::DigestMismatch,
        GrantError::IdentityDigestMismatch => DeployError::IdentityTrustMismatch,
        GrantError::ReplicaCeilingExhausted => DeployError::ReplicaCeilingExhausted,
        GrantError::BudgetExhausted => DeployError::BudgetExhausted,
        GrantError::GrantRevoked => DeployError::GrantRevoked,
        // A structurally invalid presentation (an invalid renewal
        // budget, an epoch overflow): a named class, never a
        // masquerading tuple mismatch.
        GrantError::InvalidRequest => DeployError::MalformedSubmission,
        // Unreachable through the gate's public surface today: renewed
        // epochs cannot go stale before any submission, and retargeting
        // is denied by the registry itself. Failing toward
        // UnapprovedGrant keeps the residual classes fail-closed.
        GrantError::TupleImmutable
        | GrantError::StaleEpoch
        | GrantError::LeaseExpired
        | GrantError::NoSuchBinding => DeployError::UnapprovedGrant,
    }
}

/// The node's admission record: what the node verified, honestly
/// labeled. No runtime/isolation claim exists here (INV-014).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmittedDeploy {
    grant_id: u64,
    epoch: u64,
    artifact: Digest,
    requested_replicas: u32,
    ledger_reservation: u64,
    nonce_value: String,
    submission_digest: String,
    identity_digest_value: String,
    principal_value: String,
}

impl AdmittedDeploy {
    /// The granted id this admission drew from.
    pub fn grant_id(&self) -> u64 {
        self.grant_id
    }

    /// The grant epoch at admission.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The artifact digest the node verified against its approval.
    pub fn artifact(&self) -> &Digest {
        &self.artifact
    }

    /// The replica count the submission REQUESTED (verified against the
    /// approved ceiling). The ledger reserved ONE instance binding for
    /// the grant's principal; provisioning consumes the reservation,
    /// not the requested count.
    pub fn requested_replicas(&self) -> u32 {
        self.requested_replicas
    }

    /// The ledger's reservation for this grant's one instance binding.
    pub fn ledger_reservation(&self) -> u64 {
        self.ledger_reservation
    }

    /// The committed admission nonce.
    pub fn nonce(&self) -> &str {
        &self.nonce_value
    }

    /// The digest over the admitted configuration.
    pub fn submission_digest(&self) -> &str {
        &self.submission_digest
    }

    /// The workload principal the node verified this admission for
    /// (trusted runtime context for the #295 evidence envelope).
    pub fn record_workload(&self) -> &str {
        &self.principal_value
    }

    /// The identity-config digest the node verified (issue #291,
    /// trusted runtime context for the #295 evidence envelope).
    pub fn record_identity(&self) -> &str {
        &self.identity_digest_value
    }

    /// The honest coverage label (INV-014).
    pub fn coverage(&self) -> &'static str {
        "identity-ceiling-budget-verified-against-approval-runtime-isolation-not-claimed"
    }

    /// The admission record lines for downstream evidence reports: the
    /// replica count is LABELED requested, and the ledger line states
    /// the real reservation (the record and the accounting are the same
    /// fact, not two).
    pub fn record_lines(&self) -> Vec<String> {
        vec![
            format!("artifact: {}", self.artifact.digest_string()),
            format!("identity-config: {}", self.identity_digest_value),
            format!("grant: {}/epoch {}", self.grant_id, self.epoch),
            format!(
                "replicas-requested: {} (ceiling-predicate verified; ledger reserves one instance binding)",
                self.requested_replicas
            ),
            format!("ledger-reservation: {}", self.ledger_reservation),
            format!("nonce: {}", self.nonce_value),
            format!("submission: {}", self.submission_digest),
            format!("coverage: {}", self.coverage()),
        ]
    }
}
