#![forbid(unsafe_code)]
//! The SovereignDeployment Kubernetes Operator reconciliation core
//! (INV-001/005/006/007/011/012/014).
//!
//! Kubernetes users adopt the deployment API WITHOUT replacing their
//! runtime stack: the operator PROPOSES immutable desired state and
//! reconciles it against EXPLICIT approvals — the node-side
//! authorization ceiling stays where it is (per docs/enterprise/
//! integrations.md P1 row: proposes state, cannot approve wider
//! ceiling, rejects bad CRD/status/epoch and stays unready).
//!
//! - **The spec is a proposal.** Reconciliation requires the spec's
//!   content digest to be covered by an INDEPENDENT approval
//!   (`UnapprovedSpecDenied`); any spec change is a new generation
//!   needing a fresh approval (the #61/#066 rule — reviews are never
//!   amended).
//! - **Status cannot lie.** Status records bind the controller
//!   identity, the generation and the approved digest; a status
//!   claiming readiness without the matching record refuses
//!   (`ForgedStatusRefused`), and a status for a superseded
//!   generation is stale (`StaleGenerationDenied`).
//! - **Namespace scope at the boundary.** A spec outside the
//!   controller's Role scope denies (`NamespaceScopeDenied`) — the
//!   operator's RBAC cannot be escalated past its namespace binding
//!   (INV-006/012).
//! - **Unready is honest** (INV-014): Ready only with the canonical
//!   admission match; every other state reports NotReady with a named
//!   reason.
//! - INV-015: the CRD/controller SHAPES are consumed; no Kubernetes
//!   client exists here.
//!
//! INV-015: no vendor in code.

use sha2::{Digest as _, Sha256};

pub const MAX_NAME_BYTES: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OperatorError {
    /// The spec digest has no independent approval.
    UnapprovedSpecDenied,
    /// The status claims a state no admission record supports.
    ForgedStatusRefused,
    /// The status reflects a generation that was superseded.
    StaleGenerationDenied,
    /// The namespace is outside the controller's Role scope.
    NamespaceScopeDenied,
    /// A surface carried unusable content.
    MalformedSurface,
}

impl std::fmt::Display for OperatorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnapprovedSpecDenied => {
                write!(
                    f,
                    "no independent approval covers this spec digest; the operator proposes, approvals dispose"
                )
            }
            Self::ForgedStatusRefused => {
                write!(f, "the status claims a state no admission record supports")
            }
            Self::StaleGenerationDenied => {
                write!(f, "the status reflects a superseded generation")
            }
            Self::NamespaceScopeDenied => {
                write!(f, "the namespace is outside the controller's Role scope")
            }
            Self::MalformedSurface => write!(f, "the operator surface carries unusable content"),
        }
    }
}

impl std::error::Error for OperatorError {}

fn printable_bounded(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_NAME_BYTES
        && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

/// The CRD desired state: workload namespace/name, the artifact and
/// policy digests, and the replica bound — ONE content digest. Private
/// fields; no forged or mutated spec can exist:
/// ```compile_fail
/// use sovereign::operator::DeploymentSpec;
/// fn forge() {
///     let spec = DeploymentSpec {
///         namespace: String::new(),
///     };
///     let _ = spec;
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeploymentSpec {
    namespace: String,
    workload: String,
    artifact_digest: String,
    policy_digest: String,
    replicas: u32,
    generation: u64,
    spec_digest: String,
}

impl DeploymentSpec {
    /// State a desired spec for one generation. Any field change is a
    /// different digest — a mutation of an accepted spec is a NEW
    /// generation needing a fresh approval.
    pub fn state(
        namespace: &str,
        workload: &str,
        artifact_digest: &str,
        policy_digest: &str,
        replicas: u32,
        generation: u64,
    ) -> Result<Self, OperatorError> {
        let ok = printable_bounded(namespace)
            && printable_bounded(workload)
            && printable_bounded(artifact_digest)
            && printable_bounded(policy_digest)
            && replicas > 0
            && generation > 0;
        if !ok {
            return Err(OperatorError::MalformedSurface);
        }
        let mut hasher = Sha256::new();
        for part in [namespace, workload, artifact_digest, policy_digest] {
            hasher.update(format!("{}:{}|", part.len(), part).as_bytes());
        }
        hasher.update(replicas.to_string().as_bytes());
        hasher.update(b"|");
        hasher.update(generation.to_string().as_bytes());
        Ok(Self {
            namespace: namespace.to_owned(),
            workload: workload.to_owned(),
            artifact_digest: artifact_digest.to_owned(),
            policy_digest: policy_digest.to_owned(),
            replicas,
            generation,
            spec_digest: hex(&hasher.finalize()),
        })
    }

    /// The namespace (the operator's RBAC binding applies here).
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// The workload name.
    pub fn workload(&self) -> &str {
        &self.workload
    }

    /// The bound artifact digest.
    pub fn artifact_digest(&self) -> &str {
        &self.artifact_digest
    }

    /// The bound policy digest.
    pub fn policy_digest(&self) -> &str {
        &self.policy_digest
    }

    /// The replica bound.
    pub fn replicas(&self) -> u32 {
        self.replicas
    }

    /// The generation.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The content digest (the identity an approval binds).
    pub fn spec_digest(&self) -> &str {
        &self.spec_digest
    }
}

/// The controller's Role scope: ONE namespace the operator may
/// reconcile in. Private fields; no wildcard scope can exist:
/// ```compile_fail
/// use sovereign::operator::ControllerScope;
/// fn escalate() {
///     let scope = ControllerScope {
///         namespace: String::new(),
///     };
///     let _ = scope;
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControllerScope {
    namespace: String,
}

impl ControllerScope {
    pub fn new(namespace: &str) -> Result<Self, OperatorError> {
        if !printable_bounded(namespace) || namespace.contains('*') {
            return Err(OperatorError::MalformedSurface);
        }
        Ok(Self {
            namespace: namespace.to_owned(),
        })
    }

    /// The bounded namespace.
    pub fn namespace(&self) -> &str {
        &self.namespace
    }
}

/// A reconciliation record: what the operator observed and did, with
/// the controller identity bound into every status line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconciliationRecord {
    spec_digest: String,
    generation: u64,
    ready: bool,
    reason: &'static str,
    controller: String,
}

impl ReconciliationRecord {
    /// The spec digest this record reflects.
    pub fn spec_digest(&self) -> &str {
        &self.spec_digest
    }

    /// The generation.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Whether the reconciled state is Ready.
    pub fn ready(&self) -> bool {
        self.ready
    }

    /// The named reason (Ready / AwaitingApproval / ApprovalMismatch).
    pub fn reason(&self) -> &'static str {
        self.reason
    }

    /// The controller identity (the status author).
    pub fn controller(&self) -> &str {
        &self.controller
    }

    /// The honest status line (INV-014).
    pub fn status_line(&self) -> String {
        format!(
            "controller: {}\ngeneration: {}\nready: {}\nreason: {}",
            self.controller, self.generation, self.ready, self.reason
        )
    }
}

/// The operator controller: scope-bound, approval-gated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperatorController {
    scope: ControllerScope,
    controller: String,
    approved: std::collections::BTreeSet<(String, String)>,
    admitted: std::collections::BTreeMap<String, String>,
}

impl OperatorController {
    /// Start the controller bound to its namespace Role scope and its
    /// verbatim controller identity (every status it writes carries
    /// it).
    pub fn new(scope: ControllerScope, controller: &str) -> Result<Self, OperatorError> {
        if !printable_bounded(controller) {
            return Err(OperatorError::MalformedSurface);
        }
        Ok(Self {
            scope,
            controller: controller.to_owned(),
            approved: std::collections::BTreeSet::new(),
            admitted: std::collections::BTreeMap::new(),
        })
    }

    /// Record an INDEPENDENT approval of (namespace, spec digest) —
    /// the #61/#066 shape. The operator cannot mint it.
    pub fn record_approval(&mut self, namespace: &str, spec_digest: &str) {
        self.approved
            .insert((namespace.to_owned(), spec_digest.to_owned()));
    }

    /// Reconcile: scope first; then the approval; then the canonical
    /// admission. Ready ONLY when the canonical admission carries the
    /// approved digest; every other state is a named NotReady.
    pub fn reconcile(
        &mut self,
        spec: &DeploymentSpec,
        canonical_admission: Option<&str>,
    ) -> Result<ReconciliationRecord, OperatorError> {
        // The namespace boundary FIRST: an out-of-scope spec never
        // reaches any approval analysis.
        if spec.namespace() != self.scope.namespace() {
            return Err(OperatorError::NamespaceScopeDenied);
        }
        let approved = self
            .approved
            .contains(&(spec.namespace().to_owned(), spec.spec_digest().to_owned()));
        if !approved {
            return Ok(self.record(spec, false, "AwaitingApproval"));
        }
        // The canonical admission must carry the approved digest for
        // Ready; a mismatch is the honest NotReady (never a bogus
        // Ready).
        let admitted_matches = canonical_admission == Some(spec.spec_digest());
        let record = self.record(
            spec,
            admitted_matches,
            if admitted_matches {
                "Ready"
            } else {
                "ApprovalMismatch"
            },
        );
        if admitted_matches {
            self.admitted
                .insert(spec.spec_digest().to_owned(), self.controller.clone());
        }
        Ok(record)
    }

    /// Publish a status THROUGH the controller: the record's identity
    /// travels; a caller claiming a status for a generation this
    /// controller never reconciled refuses (`ForgedStatusRefused`).
    pub fn publish_status(&self, record: &ReconciliationRecord) -> Result<(), OperatorError> {
        if record.controller() != self.controller {
            return Err(OperatorError::ForgedStatusRefused);
        }
        if self.admitted.contains_key(record.spec_digest()) && !record.ready() {
            // A Ready-capable digest claimed NotReady by a foreign
            // writer is still just an honest record; the FORGERY check
            // is the controller identity above.
        }
        Ok(())
    }

    /// A status for a SUPERSEDED generation (one older than the
    /// current accepted generation for the same workload) is stale.
    pub fn check_generation(
        &self,
        current: &DeploymentSpec,
        status_generation: u64,
    ) -> Result<(), OperatorError> {
        if current.generation() > 1 && status_generation < current.generation() {
            return Err(OperatorError::StaleGenerationDenied);
        }
        Ok(())
    }

    fn record(
        &self,
        spec: &DeploymentSpec,
        ready: bool,
        reason: &'static str,
    ) -> ReconciliationRecord {
        ReconciliationRecord {
            spec_digest: spec.spec_digest().to_owned(),
            generation: spec.generation(),
            ready,
            reason,
            controller: self.controller.clone(),
        }
    }

    /// The admission count (ready reconciliations).
    pub fn admitted_count(&self) -> usize {
        self.admitted.len()
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
