#![forbid(unsafe_code)]
//! Gateway decision enforcement before external side effects (INV-002/005/010).
//!
//! Identity is resolved from host facts through the instance registry; Cedar
//! evaluates identity–operation–resource against a fixed installed policy
//! epoch. DNS, credential lookup, dial and similar effects occur only after an
//! allow decision — the [`SideEffectJournal`] is the test seam; production
//! wiring substitutes real connectors later.
//!
//! Audit records are **redacted**: workload, operation, resource id,
//! policy/epoch digests, decision class and outcome — never payloads,
//! credentials or guest-supplied secrets (INV-013).

use crate::compile::CompiledPolicy;
use crate::identity::{HostFacts, IdentityError, InstanceRecord, InstanceRegistry};

use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityUid, PolicySet, Request, Schema,
};
use serde_json::json;
use std::{error::Error, fmt};

const MAX_FIELD_BYTES: usize = 128;

/// One externally visible operation the gateway may admit or deny.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationRequest {
    operation: String,
    resource_namespace: String,
    resource_owner: String,
    resource_name: String,
    request_bytes: Option<u64>,
    response_bytes: Option<u64>,
    /// The epoch the caller presents; must match the installed policy epoch.
    policy_epoch: u64,
    /// An optional guest-claimed workload. When present and it disagrees with
    /// the host-derived principal, the request denies before evaluation
    /// (cross-workload substitution, fail closed).
    claimed_workload: Option<String>,
}

impl OperationRequest {
    /// A structurally valid operation request. Invalid shapes deny at dispatch.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        operation: impl Into<String>,
        resource_namespace: impl Into<String>,
        resource_owner: impl Into<String>,
        resource_name: impl Into<String>,
        request_bytes: Option<u64>,
        response_bytes: Option<u64>,
        policy_epoch: u64,
        claimed_workload: Option<String>,
    ) -> Result<Self, EnforcementError> {
        let request = Self {
            operation: operation.into(),
            resource_namespace: resource_namespace.into(),
            resource_owner: resource_owner.into(),
            resource_name: resource_name.into(),
            request_bytes,
            response_bytes,
            policy_epoch,
            claimed_workload,
        };
        if request.operation.is_empty()
            || request.operation.len() > MAX_FIELD_BYTES
            || request.resource_namespace.is_empty()
            || request.resource_namespace.len() > MAX_FIELD_BYTES
            || request.resource_owner.is_empty()
            || request.resource_owner.len() > MAX_FIELD_BYTES
            || request.resource_name.is_empty()
            || request.resource_name.len() > MAX_FIELD_BYTES
        {
            return Err(EnforcementError::InvalidRequest);
        }
        if let Some(claimed) = &request.claimed_workload
            && (claimed.is_empty() || claimed.len() > MAX_FIELD_BYTES)
        {
            return Err(EnforcementError::InvalidRequest);
        }
        Ok(request)
    }

    pub fn policy_epoch(&self) -> u64 {
        self.policy_epoch
    }
}

/// Counts simulated side effects. Incremented only after an allow decision.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SideEffectJournal {
    external_effects: u64,
}

impl SideEffectJournal {
    pub fn external_effects(&self) -> u64 {
        self.external_effects
    }

    fn record_allow(&mut self) {
        self.external_effects += 1;
    }
}

/// One redacted audit record. No credential or payload material is stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditRecord {
    principal: String,
    operation: String,
    resource: String,
    policy_digest: String,
    policy_epoch: u64,
    decision: AuditDecision,
    reason: DenialClass,
    outcome: AuditOutcome,
}

/// Allow or deny for the audit trail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditDecision {
    Allow,
    Deny,
}

/// The failure class named in the audit (INV-013). Allow uses `Permitted`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DenialClass {
    Permitted,
    NoPolicyInstalled,
    InvalidRequest,
    MissingIdentity,
    SupersededIdentity,
    RevokedIdentity,
    StalePolicyEpoch,
    PolicyDigestMismatch,
    CrossWorkload,
    PolicyDenied,
    EvaluatorFailure,
}

/// Whether an external side effect ran. Denies never dispatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditOutcome {
    NoSideEffect,
    Dispatched,
}

impl AuditRecord {
    pub fn decision(&self) -> AuditDecision {
        self.decision
    }

    pub fn reason(&self) -> DenialClass {
        self.reason
    }

    pub fn outcome(&self) -> AuditOutcome {
        self.outcome
    }

    pub fn policy_epoch(&self) -> u64 {
        self.policy_epoch
    }

    /// Redacted text for operators. Deliberately excludes payloads and secrets.
    pub fn redacted_summary(&self) -> String {
        format!(
            "principal={} operation={} resource={} policy_digest={} epoch={} decision={:?} reason={:?} outcome={:?}",
            self.principal,
            self.operation,
            self.resource,
            self.policy_digest,
            self.policy_epoch,
            self.decision,
            self.reason,
            self.outcome,
        )
    }
}

/// The result of one dispatch attempt. Denials still produce a redacted audit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DispatchResult {
    Allowed(AuditRecord),
    Denied {
        audit: AuditRecord,
        error: EnforcementError,
    },
}

/// Dispatch failure class.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnforcementError {
    InvalidRequest,
    NoPolicyInstalled,
    MissingIdentity,
    SupersededIdentity,
    RevokedIdentity,
    StalePolicyEpoch,
    PolicyDigestMismatch,
    CrossWorkload,
    PolicyDenied,
    EvaluatorFailure,
    BrokenPolicy,
}

impl EnforcementError {
    fn from_identity(error: IdentityError) -> Self {
        match error {
            IdentityError::UnknownInstance => Self::MissingIdentity,
            IdentityError::SupersededInstance => Self::SupersededIdentity,
            IdentityError::RevokedInstance => Self::RevokedIdentity,
            _ => Self::MissingIdentity,
        }
    }

    pub fn denial_class(&self) -> DenialClass {
        match self {
            Self::InvalidRequest => DenialClass::InvalidRequest,
            Self::NoPolicyInstalled => DenialClass::NoPolicyInstalled,
            Self::MissingIdentity => DenialClass::MissingIdentity,
            Self::SupersededIdentity => DenialClass::SupersededIdentity,
            Self::RevokedIdentity => DenialClass::RevokedIdentity,
            Self::StalePolicyEpoch => DenialClass::StalePolicyEpoch,
            Self::PolicyDigestMismatch => DenialClass::PolicyDigestMismatch,
            Self::CrossWorkload => DenialClass::CrossWorkload,
            Self::PolicyDenied => DenialClass::PolicyDenied,
            Self::EvaluatorFailure => DenialClass::EvaluatorFailure,
            Self::BrokenPolicy => DenialClass::EvaluatorFailure,
        }
    }
}

impl fmt::Display for EnforcementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest => write!(f, "gateway request is structurally invalid"),
            Self::NoPolicyInstalled => write!(f, "no policy is installed on the gateway"),
            Self::MissingIdentity => write!(f, "no active identity is bound to the host facts"),
            Self::SupersededIdentity => write!(
                f,
                "the identity belongs to a superseded generation; only the current generation may invoke"
            ),
            Self::RevokedIdentity => write!(f, "the identity is revoked"),
            Self::StalePolicyEpoch => {
                write!(f, "the presented policy epoch is stale")
            }
            Self::PolicyDigestMismatch => write!(
                f,
                "the instance policy digest does not match the installed policy"
            ),
            Self::CrossWorkload => write!(
                f,
                "the guest claimed a different workload than the host-bound identity"
            ),
            Self::PolicyDenied => write!(f, "the policy evaluator denied the operation"),
            Self::EvaluatorFailure => write!(f, "the policy evaluator failed closed"),
            Self::BrokenPolicy => write!(f, "the installed policy artifacts are unusable"),
        }
    }
}

impl Error for EnforcementError {}

struct CedarRuntime {
    policies: String,
    schema: String,
}

fn evaluate_cedar(
    schema_text: &str,
    policies_text: &str,
    principal: &str,
    operation: &str,
    resource_eid: &str,
    request_bytes: Option<u64>,
    response_bytes: Option<u64>,
) -> Result<bool, EnforcementError> {
    let schema =
        Schema::from_json_str(schema_text).map_err(|_| EnforcementError::EvaluatorFailure)?;
    let policies: PolicySet = policies_text
        .parse()
        .map_err(|_| EnforcementError::EvaluatorFailure)?;
    let entities =
        Entities::from_json_str("[]", None).map_err(|_| EnforcementError::EvaluatorFailure)?;
    let principal: EntityUid = format!(r#"Workload::"{principal}""#)
        .parse()
        .map_err(|_| EnforcementError::EvaluatorFailure)?;
    let action: EntityUid = format!(r#"Action::"{operation}""#)
        .parse()
        .map_err(|_| EnforcementError::EvaluatorFailure)?;
    let resource: EntityUid = format!(r#"Resource::"{resource_eid}""#)
        .parse()
        .map_err(|_| EnforcementError::EvaluatorFailure)?;
    let mut context_body = json!({});
    if let Some(bytes) = request_bytes {
        let bytes = i64::try_from(bytes).map_err(|_| EnforcementError::EvaluatorFailure)?;
        context_body["request_bytes"] = json!(bytes);
    }
    if let Some(bytes) = response_bytes {
        let bytes = i64::try_from(bytes).map_err(|_| EnforcementError::EvaluatorFailure)?;
        context_body["response_bytes"] = json!(bytes);
    }
    let context = Context::from_json_value(context_body, Some((&schema, &action)))
        .map_err(|_| EnforcementError::EvaluatorFailure)?;
    let cedar_request = Request::new(principal, action, resource, context, Some(&schema))
        .map_err(|_| EnforcementError::EvaluatorFailure)?;
    let response = Authorizer::new().is_authorized(&cedar_request, &policies, &entities);
    match response.decision() {
        Decision::Allow => {
            if response.diagnostics().errors().next().is_some() {
                return Err(EnforcementError::EvaluatorFailure);
            }
            Ok(true)
        }
        _ => Ok(false),
    }
}

impl CedarRuntime {
    fn load(compiled: &CompiledPolicy) -> Result<Self, EnforcementError> {
        CompiledPolicy::verify_artifacts(compiled.policies(), compiled.schema())
            .map_err(|_| EnforcementError::BrokenPolicy)?;
        Ok(Self {
            policies: compiled.policies().to_owned(),
            schema: compiled.schema().to_owned(),
        })
    }

    fn allows(
        &self,
        principal: &str,
        request: &OperationRequest,
    ) -> Result<bool, EnforcementError> {
        let resource_eid = format!(
            "{}:{}:{}",
            request.resource_namespace, request.resource_owner, request.resource_name
        );
        evaluate_cedar(
            &self.schema,
            &self.policies,
            principal,
            &request.operation,
            &resource_eid,
            request.request_bytes,
            request.response_bytes,
        )
    }
}

/// The enforcement gateway: install policy once, dispatch with identity first.
///
/// ```compile_fail
/// use sovereign::enforcement::EnforcementGateway;
/// let _ = EnforcementGateway { digest: None, epoch: 0, runtime: None };
/// ```
pub struct EnforcementGateway {
    digest: Option<String>,
    epoch: u64,
    runtime: Option<CedarRuntime>,
}

impl Default for EnforcementGateway {
    fn default() -> Self {
        Self::new()
    }
}

impl EnforcementGateway {
    pub fn new() -> Self {
        Self {
            digest: None,
            epoch: 0,
            runtime: None,
        }
    }

    /// Install the effective policy and its epoch. Replaces any prior install.
    pub fn install(
        &mut self,
        compiled: CompiledPolicy,
        epoch: u64,
    ) -> Result<(), EnforcementError> {
        if epoch == 0 {
            return Err(EnforcementError::InvalidRequest);
        }
        let runtime = CedarRuntime::load(&compiled)?;
        self.digest = Some(compiled.digest().to_owned());
        self.epoch = epoch;
        self.runtime = Some(runtime);
        Ok(())
    }

    pub fn policy_digest(&self) -> Option<&str> {
        self.digest.as_deref()
    }

    pub fn policy_epoch(&self) -> u64 {
        self.epoch
    }

    /// Authorize, then optionally record a side effect. Identity and policy
    /// checks always precede evaluation; evaluation precedes effects.
    pub fn dispatch(
        &self,
        registry: &InstanceRegistry,
        facts: HostFacts,
        request: OperationRequest,
        journal: &mut SideEffectJournal,
    ) -> DispatchResult {
        let Some(runtime) = self.runtime.as_ref() else {
            return DispatchResult::Denied {
                audit: self.audit_anonymous(
                    &request,
                    AuditDecision::Deny,
                    DenialClass::NoPolicyInstalled,
                ),
                error: EnforcementError::NoPolicyInstalled,
            };
        };
        let Some(digest) = self.digest.as_ref() else {
            return DispatchResult::Denied {
                audit: self.audit_anonymous(
                    &request,
                    AuditDecision::Deny,
                    DenialClass::NoPolicyInstalled,
                ),
                error: EnforcementError::NoPolicyInstalled,
            };
        };

        let record = match registry.authorize(facts) {
            Ok(record) => record,
            Err(error) => {
                let failure = EnforcementError::from_identity(error);
                return DispatchResult::Denied {
                    audit: self.audit_anonymous(
                        &request,
                        AuditDecision::Deny,
                        failure.denial_class(),
                    ),
                    error: failure,
                };
            }
        };

        if let Some(error) = self.pre_dispatch(record, digest, &request) {
            let audit = self.audit(
                record,
                &request,
                digest,
                AuditDecision::Deny,
                error.denial_class(),
            );
            return DispatchResult::Denied { audit, error };
        }

        match runtime.allows(record.principal(), &request) {
            Ok(true) => {
                journal.record_allow();
                DispatchResult::Allowed(self.audit(
                    record,
                    &request,
                    digest,
                    AuditDecision::Allow,
                    DenialClass::Permitted,
                ))
            }
            Ok(false) => {
                let audit = self.audit(
                    record,
                    &request,
                    digest,
                    AuditDecision::Deny,
                    DenialClass::PolicyDenied,
                );
                DispatchResult::Denied {
                    audit,
                    error: EnforcementError::PolicyDenied,
                }
            }
            Err(error) => {
                let audit = self.audit(
                    record,
                    &request,
                    digest,
                    AuditDecision::Deny,
                    DenialClass::EvaluatorFailure,
                );
                DispatchResult::Denied { audit, error }
            }
        }
    }

    fn pre_dispatch(
        &self,
        record: &InstanceRecord,
        digest: &str,
        request: &OperationRequest,
    ) -> Option<EnforcementError> {
        if request.policy_epoch != self.epoch {
            return Some(EnforcementError::StalePolicyEpoch);
        }
        if record.policy_digest() != digest {
            return Some(EnforcementError::PolicyDigestMismatch);
        }
        if let Some(claimed) = &request.claimed_workload
            && claimed != record.principal()
        {
            return Some(EnforcementError::CrossWorkload);
        }
        None
    }

    fn audit(
        &self,
        record: &InstanceRecord,
        request: &OperationRequest,
        digest: &str,
        decision: AuditDecision,
        reason: DenialClass,
    ) -> AuditRecord {
        let outcome = if decision == AuditDecision::Allow {
            AuditOutcome::Dispatched
        } else {
            AuditOutcome::NoSideEffect
        };
        AuditRecord {
            principal: record.principal().to_owned(),
            operation: request.operation.clone(),
            resource: format!(
                "{}:{}:{}",
                request.resource_namespace, request.resource_owner, request.resource_name
            ),
            policy_digest: digest.to_owned(),
            policy_epoch: request.policy_epoch,
            decision,
            reason,
            outcome,
        }
    }

    fn audit_anonymous(
        &self,
        request: &OperationRequest,
        decision: AuditDecision,
        reason: DenialClass,
    ) -> AuditRecord {
        AuditRecord {
            principal: String::new(),
            operation: request.operation.clone(),
            resource: format!(
                "{}:{}:{}",
                request.resource_namespace, request.resource_owner, request.resource_name
            ),
            policy_digest: self.digest.clone().unwrap_or_default(),
            policy_epoch: request.policy_epoch,
            decision,
            reason,
            outcome: AuditOutcome::NoSideEffect,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::AuthorityGraph;
    use crate::manifest::Manifest;

    const MANIFEST: &str = r#"{
        "version": 1,
        "workload": "payments",
        "capabilities": [
            { "name": "create", "operation": "payment.create",
              "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
              "constraints": [ { "kind": "max_request_bytes", "limit": 64 } ] },
            { "name": "read", "operation": "payment.read",
              "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
              "constraints": [ { "kind": "max_request_bytes", "limit": 4096 } ] }
        ]
    }"#;

    #[test]
    fn cedar_runtime_matches_fixture() {
        let graph = AuthorityGraph::of(&Manifest::parse(MANIFEST.as_bytes()).unwrap());
        let compiled = CompiledPolicy::compile(&graph).unwrap();
        let runtime = CedarRuntime::load(&compiled).unwrap();
        let request = OperationRequest::new(
            "payment.create",
            "payments",
            "account-a",
            "intents",
            Some(32),
            None,
            1,
            None,
        )
        .unwrap();
        assert!(
            evaluate_cedar(
                compiled.schema(),
                compiled.policies(),
                "payments",
                "payment.create",
                "payments:account-a:intents",
                Some(32),
                None,
            )
            .unwrap()
        );
        assert_eq!(runtime.allows("payments", &request), Ok(true));
    }
}
