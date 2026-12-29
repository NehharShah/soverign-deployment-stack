//! Capability-scoped model inference and MCP access for an isolated agent
//! (issue #296).
//!
//! The authority model is workload-neutral: an agent's tool integrations must
//! preserve the independently approved authority ceiling, not replace it with
//! broad outbound networking or credential distribution. This module is a
//! thin **host-side broker** that composes existing primitives — it proposes
//! no new adapter, because `connector::ConnectorSpec` already represents the
//! exact-match HTTP semantics an agent tool needs (one endpoint, one method,
//! one path, bounded request/response bytes, host-side single-location
//! credential injection, `INV-003`), and `grant::GrantRegistry` already
//! represents the budgeted, token-linearized effect ceiling.
//!
//! Composition surface:
//!
//! - **Tool catalog.** A host-assigned name → capability map that the agent
//!   can invoke only by catalogued name (`InvocationDeny::UnknownTool`
//!   otherwise). The catalog is private, host-constructed, and duplicate-
//!   closed; there is **no** API that accepts a capability definition
//!   sourced from agent or model output, so a model response or tool
//!   instruction structurally cannot mint capability, network egress,
//!   credential or budget. The fence is structural (types + private
//!   fields), not a content scanner.
//! - **Budgeted invocation.** Admission under the tool's connector spec,
//!   then a reserved effect count against the grant's approved ceiling,
//!   settled by `commit` on completion. Only a **fresh** reservation drives
//!   a fresh dispatch: a re-presented token (`Retry` from `reserve`) is
//!   refused as `InvocationDeny::DuplicateOperationToken` before anything
//!   dispatches, so replay can never become a free external effect. At
//!   `complete`, settlement requires a fresh `commit` — a swept lease
//!   tombstone or any non-`Committed` registry answer is named
//!   `Settlement::SettleFailed` (fail closed on an occurred-but-uncharged
//!   exchange). Exhaustion denies `InvocationDeny::BudgetExhausted` before
//!   dispatch. Reservation happens after admission, so a connector denial
//!   consumes nothing.
//! - **Credential-reflection gate.** The broker denies an attempt whose
//!   declared headers carry the credential reference before any reservation
//!   or dispatch. The credential is host-held and injected at dispatch only
//!   (`INV-003`) — anything the agent declares that *is* the credential is
//!   a reflection or guessing attempt. The attempt payload is harness-held
//!   post-admission, so payload-byte gating is a dispatch-layer concern;
//!   this module declines to invent an inspection surface that does not
//!   exist for it, and `scan_output` names the mirror-image check on the
//!   response path instead.
//! - **Opaque output.** Completed responses return wrapped in
//!   `OutputPayload` (raw bytes plus the producing spec digest). No accessor
//!   here — or in `crate::grant` — accepts this type as input, and
//!   `LiveInvocation` is consumed exactly once by `complete`, so model/tool
//!   output structurally cannot extend runtime authority.
//!
//! Honesty (INV-014): the broker performs no I/O. Dispatch is the harness
//! writing gate-produced bytes onto a real socket only after admission and
//! budget reservation (the #031 harness pattern). The versioned reference
//! interface (`REFERENCE_INTERFACE_VERSION`) is the optional surface other
//! agent applications bind against without a shared orchestrator.

use crate::connector::{
    AdmitOutcome, CompletionOutcome, ConnectorError, HttpAttempt, Lease, RestrictedConnector,
};
use crate::grant::{GrantError, GrantRegistry, OperationToken, ReservationInput, SpendOutcome};

/// Versioned, optional reference interface (V1). Other agent applications
/// bind against these types; the version gates silent semantic change.
pub const REFERENCE_INTERFACE_VERSION: u16 = 1;

/// Why the broker refused an invocation. `AtConnector` carries the exact
/// connector denial class (`MethodMismatch` for a disallowed method,
/// `HostMismatch` for a wrong destination, size/shape classes for overbound
/// payloads); all of them are pre-dispatch with no side effect, per the
/// connector's own accounting (`INV-013`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InvocationDeny {
    /// The requested tool name is not in the host-assigned catalog.
    UnknownTool,
    /// The attempt declares the credential reference in its headers, before
    /// any reservation or dispatch.
    CredentialReflection,
    /// The runtime budget under the approved grant cannot afford the tool's
    /// declared effect count.
    BudgetExhausted,
    /// The grant was revoked.
    GrantRevoked,
    /// The presented budget epoch is stale.
    StaleEpoch,
    /// The token does not belong to this broker's node.
    WrongNode,
    /// The registration input was unusable.
    InvalidRegistration,
    /// The operation token was already used by a previous invocation. The
    /// first decision stands; this invocation never happened and dispatches
    /// nothing.
    DuplicateOperationToken,
    /// The connector spec refused the attempt; zero side effect.
    AtConnector(ConnectorError),
}

/// A catalogued agent tool. Host-constructed and immutable afterwards.
#[derive(Debug)]
pub struct ToolCapability {
    name: String,
    connector: RestrictedConnector,
    /// Effects counted against the grant budget per invocation.
    effects_per_use: u64,
    /// Whether the host declares the tool read-only. This flag is *only* a
    /// descriptive audit surface: enforcement is the connector spec's exact
    /// method/endpoint match (a POST against a read-only tool is denied by
    /// the spec, never by this flag). The flag never substitutes for the
    /// spec; the spec is always consulted.
    read_only: bool,
    /// Fixture/provider label for the audit trail (e.g. model inference vs
    /// MCP-style tool). Not a secret; the spec owns the endpoint.
    kind_note: &'static str,
}

/// The wrapped response of a completed invocation: opaque bytes plus the
/// producing capability's spec digest. There is no accessor here — or in
/// `crate::grant` — that accepts this type as input, so model/tool output
/// cannot be fed back into authority state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputPayload {
    bytes: Vec<u8>,
    source_spec_digest: String,
}

impl OutputPayload {
    /// Host-side wrap of raw response bytes for classification. Still
    /// opaque data — this constructor grants no authority and cannot reach
    /// catalog, grant, credential or budget state.
    pub fn from_raw(bytes: Vec<u8>, source_spec_digest: impl AsRef<str>) -> Self {
        Self {
            bytes,
            source_spec_digest: source_spec_digest.as_ref().to_owned(),
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn source_spec_digest(&self) -> &str {
        &self.source_spec_digest
    }
}

/// Declared classification surface for output content. `scan_output` never
/// makes untrusted content trusted, and nothing it classifies is used by
/// the broker; it exists so an application can name the credential-
/// reflection category on the return path instead of inventing its own.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OutputVerdict {
    /// Classified as data by the caller's own rules; nothing here grants it.
    Data,
    /// The output carries the credential reference string verbatim.
    CredentialReflection,
}

/// Settlement of a completed invocation's budget.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Settlement {
    /// The response honored the contract; the effect settled exactly once.
    Completed,
    /// The upstream response violated the contract after dispatch. The
    /// external effect occurred and the budget still settles for it — the
    /// response quality and its cost are separate facts.
    ResponseRejected,
    /// The exchange timed out. The dispatch effect occurred; the budget
    /// still settles for it.
    TimedOut,
    /// The registry refused the settlement (lease expired first, or revoke
    /// won the race): fail closed.
    SettleFailed,
}

/// The audit record of one broker decision, redacted by construction: names
/// and classes only, never credential material or payloads (INV-013).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvocationAudit {
    pub tool: String,
    pub kind_note: &'static str,
    pub declared_read_only: bool,
    pub effects: u64,
    pub interface_version: u16,
    pub settlement: Settlement,
    /// Exact connector-level denial class, when the refusal happened at the
    /// connector boundary.
    pub connector_error: Option<ConnectorError>,
}

/// A reservation that passed every gate and is waiting for its exchange to
/// be completed. Owns the connector lease; consumed exactly once.
#[derive(Debug)]
pub struct LiveInvocation {
    lease: Lease,
    grant_id: u64,
    epoch: u64,
    token: OperationToken,
    tool: String,
    effects: u64,
    declared_read_only: bool,
    kind_note: &'static str,
}

/// The host-side agent broker: catalog + budgeted invocation + reflection
/// gate. Holds no credential (the connector's credential reference is a
/// pointer only the host dispatch layer resolves) and holds no grant — the
/// registry is passed per call, which keeps one serialization point per
/// invocation.
#[derive(Debug, Default)]
pub struct AgentBroker {
    catalog: Vec<ToolCapability>,
    node: String,
}

impl AgentBroker {
    /// Host-side construction over one node. The node must match the grant's
    /// node at invocation time; the registry enforces that (WrongNode).
    pub fn new(node: impl AsRef<str>) -> Self {
        Self {
            catalog: Vec::new(),
            node: node.as_ref().to_owned(),
        }
    }

    /// Register a host-supplied capability. This is the only path into the
    /// catalog; nothing in the module reaches it from `OutputPayload`.
    /// Duplicate names and zero-effect entries refuse: an overwrite could
    /// silently replace an already-approved capability, and a zero-effect
    /// tool would claim uninvoiced authority.
    pub fn register(
        &mut self,
        name: impl AsRef<str>,
        connector: RestrictedConnector,
        effects_per_use: u64,
        read_only: bool,
        kind_note: &'static str,
    ) -> Result<(), InvocationDeny> {
        let name = name.as_ref();
        if name.is_empty() || effects_per_use == 0 {
            return Err(InvocationDeny::InvalidRegistration);
        }
        if self.catalog.iter().any(|t| t.name == name) {
            return Err(InvocationDeny::InvalidRegistration);
        }
        self.catalog.push(ToolCapability {
            name: name.to_owned(),
            connector,
            effects_per_use,
            read_only,
            kind_note,
        });
        Ok(())
    }

    /// The agent-visible catalog surface: names only, never specs,
    /// endpoints or credentials.
    pub fn catalog_names(&self) -> Vec<&str> {
        self.catalog.iter().map(|t| t.name.as_str()).collect()
    }

    /// Classify output content against a credential reference. Stated
    /// limits: a byte scan is advisory, not a trust transformation — the
    /// enforcing control is the structural fence (output is opaque to both
    /// the broker and the registry).
    pub fn scan_output(&self, output: &OutputPayload, credential_ref: &str) -> OutputVerdict {
        if credential_ref.is_empty() {
            return OutputVerdict::Data;
        }
        let needle = credential_ref.as_bytes();
        if output.bytes.windows(needle.len()).any(|w| w == needle) {
            return OutputVerdict::CredentialReflection;
        }
        OutputVerdict::Data
    }

    /// Invoke a catalogued tool under the grant's budget and the tool's
    /// connector spec. The gate order is fixed and disclosed: (1) catalog
    /// lookup, (2) credential-reflection gate, (3) connector admission,
    /// (4) budget reservation. A refusal at any step before (4) costs zero
    /// budget; a refusal at (4) costs zero dispatch. On success one effect
    /// is reserved and held in `LiveInvocation` for `complete`.
    #[allow(clippy::too_many_arguments)]
    pub fn invoke(
        &mut self,
        registry: &mut GrantRegistry,
        grant_id: u64,
        epoch: u64,
        token: &OperationToken,
        tool_name: &str,
        attempt: &HttpAttempt,
        now: u64,
        lease_ttl: u64,
        credential_ref: &str,
    ) -> Result<LiveInvocation, InvocationDeny> {
        // (1) catalog: uncatalogued tools never reach a spec.
        let tool_idx = self
            .catalog
            .iter()
            .position(|t| t.name == tool_name)
            .ok_or(InvocationDeny::UnknownTool)?;
        // (2) reflection gate, before admission and reservation.
        if Self::reflects_credential(attempt, credential_ref) {
            return Err(InvocationDeny::CredentialReflection);
        }
        // (3) connector admission against the exact-match spec.
        let lease = match self.catalog[tool_idx].connector.admit(attempt) {
            AdmitOutcome::Admitted { lease, .. } => lease,
            AdmitOutcome::Denied { error, .. } => {
                return Err(InvocationDeny::AtConnector(error));
            }
        };
        // (4) budget reservation against the approved ceiling.
        let effects = self.catalog[tool_idx].effects_per_use;
        let read_only = self.catalog[tool_idx].read_only;
        let kind_note = self.catalog[tool_idx].kind_note;
        let name = self.catalog[tool_idx].name.clone();
        let reservation = registry.reserve(
            grant_id,
            &ReservationInput {
                epoch,
                node: &self.node,
                token,
                amount: effects,
                now,
                lease_ttl,
            },
        );
        match reservation {
            // Only a fresh reservation may drive a fresh dispatch. A
            // re-presented token (`Retry`) is refused: the first decision
            // stands for the FIRST invocation, and this invocation never
            // happened — any dispatch on `Retry` would be an uncharged
            // external effect. (`Reserve` cannot return `Committed`; a
            // defensive regression there is refused the same way even
            // though, for `Committed`, the deny name is approximate — the
            // invariant that matters is: no fresh dispatch without a fresh
            // reservation.)
            Ok(SpendOutcome::Reserved) => {}
            Ok(SpendOutcome::Retry) | Ok(SpendOutcome::Committed) => {
                return Err(InvocationDeny::DuplicateOperationToken);
            }
            Err(GrantError::BudgetExhausted) => return Err(InvocationDeny::BudgetExhausted),
            Err(GrantError::GrantRevoked) => return Err(InvocationDeny::GrantRevoked),
            Err(GrantError::StaleEpoch) => return Err(InvocationDeny::StaleEpoch),
            Err(GrantError::WrongNode) => return Err(InvocationDeny::WrongNode),
            Err(_) => return Err(InvocationDeny::InvalidRegistration),
        }
        Ok(LiveInvocation {
            lease,
            grant_id,
            epoch,
            token: token.clone(),
            tool: name,
            effects,
            declared_read_only: read_only,
            kind_note,
        })
    }

    /// Complete a live invocation with the real (host-exchanged) response
    /// bytes: consume the lease, validate the response contract, settle the
    /// reserved budget. The commit happens whenever the upstream exchange
    /// occurred — including rejected responses and timeouts — because the
    /// external effect and its cost are facts the budget must record ONLY
    /// if the registry actually charges it now: a fresh `commit` settles;
    /// `Retry` (already settled, or a lease swept to a zero-charge
    /// tombstone by expiry) names the occurred-but-uncharged case and fails
    /// closed as `Settlement::SettleFailed` — it is never passed through as
    /// an invisible success.
    pub fn complete(
        &mut self,
        registry: &mut GrantRegistry,
        invocation: LiveInvocation,
        response_bytes: &[u8],
        now: u64,
    ) -> Result<(InvocationAudit, Option<OutputPayload>), ConnectorError> {
        let LiveInvocation {
            lease,
            grant_id,
            epoch,
            token,
            tool,
            effects,
            declared_read_only,
            kind_note,
        } = invocation;
        let spec_digest = self
            .catalog
            .iter()
            .position(|t| t.name == tool)
            .map(|i| self.catalog[i].connector.spec_digest())
            .ok_or(ConnectorError::InvalidAttempt)?;
        let (settlement, connector_error) = match self
            .catalog
            .iter()
            .position(|t| t.name == tool)
            .map(|i| self.catalog[i].connector.complete(lease, response_bytes))
        {
            Some(CompletionOutcome::Completed { .. }) => (Settlement::Completed, None),
            Some(CompletionOutcome::Rejected { error, .. }) => {
                let e = error.clone();
                (Settlement::ResponseRejected, Some(e))
            }
            Some(CompletionOutcome::TimedOut { .. }) => (Settlement::TimedOut, None),
            None => (Settlement::SettleFailed, None),
        };
        // Settle the budget for the effect that occurred. Only a fresh
        // commit is a successful settle: `Retry` from commit means the
        // lease's first decision was NOT a spend recorded now (it was
        // already settled once or was swept to a zero-charge tombstone by
        // lease expiry) — an occurred effect with no charge is exactly the
        // fail-closed case, so it is named SettleFailed, not passed through.
        let settle = registry.commit(grant_id, epoch, &token, now);
        let settlement = match settle {
            Ok(SpendOutcome::Committed) => settlement,
            Ok(SpendOutcome::Reserved) | Ok(SpendOutcome::Retry) => Settlement::SettleFailed,
            Err(_) => Settlement::SettleFailed,
        };
        Ok((
            InvocationAudit {
                tool,
                kind_note,
                declared_read_only,
                effects,
                interface_version: REFERENCE_INTERFACE_VERSION,
                settlement,
                connector_error,
            },
            Some(OutputPayload {
                bytes: response_bytes.to_vec(),
                source_spec_digest: spec_digest,
            }),
        ))
    }

    fn reflects_credential(attempt: &HttpAttempt, credential_ref: &str) -> bool {
        !credential_ref.is_empty()
            && attempt
                .headers()
                .iter()
                .any(|(k, v)| k.contains(credential_ref) || v.contains(credential_ref))
    }
}
