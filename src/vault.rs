#![forbid(unsafe_code)]
//! Vault-backed temporary credential leases (INV-001/003/005/010/012/013/014).
//!
//! The hosted-lease lifecycle stage built on the #28 secret-provider boundary:
//! for a validated, host-approved [`VaultRoleConfig`] — an approved
//! [`SecretAllocation`] plus the Vault mount
//! and role the host owns — the broker obtains, renews and revokes one
//! short-lived lease per guest request. The lease is a **fixture-level**
//! lifecycle: the frames it hands out are bounded bytes the caller writes onto
//! the inherited socket/pipe to the external Vault, exactly as the #28
//! secret adapter and the #27 decider adapter do. No socket, TLS or live Vault
//! exists in this module.
//!
//! What this guarantees by construction:
//!
//! - **Scoped role/lease before any Vault call.** The guest-declared request
//!   must match the approved mount, role, purpose, reference and destination
//!   exactly; no frame is built and no effect is recorded otherwise. The guest
//!   can never select a different mount, role, reference or destination
//!   (INV-010/012).
//! - **Fail-closed Vault handling.** Strict error frames (`unavailable`,
//!   `denied`, `not_found`) deny with a named class; the module never retries,
//!   never substitutes and never falls back to a broader or cached credential;
//!   there is no cached credential in this module at all. A failure does not
//!   poison the broker: a later valid acquire still succeeds (INV-005).
//! - **Bounded renewal.** Renewal extends the lease expiry in place but never
//!   past `issued_at + max_ttl`; a response claiming more is refused
//!   (`UnboundedTtl`). A non-renewable lease refuses renewal; an expired lease
//!   refuses renewal (`LeaseExpired`).
//! - **Terminal, dispatched revocation.** `revoke` hands a revoke frame to
//!   Vault, validates its response, records the lease id and marks the local
//!   handle dead (renewal, renewal-request dispatch and re-granting the id all
//!   fail closed afterwards). Revocation here is exactly one dispatch plus
//!   local bookkeeping — the upstream mechanism behind the frame is the real
//!   transport's responsibility and remains UNKNOWN (INV-014).
//! - **No credential in error/log/audit.** Lease-id bytes live only inside the
//!   host-side [`VaultLease`] handle (its Debug output prints counts and
//!   flags, never bytes). Audits name purpose, mount, role, destination,
//!   decision, reason and outcome — never bytes, never payloads (INV-013).
//! - **Strict wire framing.** Request/response/error frames are strict JSON
//!   (`deny_unknown_fields`), size-bounded and versioned (`v: 1`). The guest
//!   never supplies a frame; the host constructs every frame from the
//!   approved configuration.
//! - **Effects once per real lifecycle event.** Grants, renewals and
//!   revocations count exactly one; denials count nothing.
//!
//! What is deliberately **not** done here: the external Vault, its socket and
//! TLS termination, lease durability across a host restart, and credential
//! injection at dispatch are transport-layer concerns. A real Vault's storage
//! engine, revoke-propagation and restart behavior are not exercised by this
//! fixture. Honest status: DECLARED design with VERIFIED validation/lifecycle
//! semantics at the fixture level; live Vault behavior and transport remain
//! UNKNOWN (INV-014).

use crate::connector::Endpoint;
use crate::secrets::{ScopeRef, SecretAllocation};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::time::{Duration, Instant};

const MAX_FRAME_BYTES: usize = 16384;
/// A lease id carries Vault-adjacent material; bounded like a credential.
const MAX_LEASE_ID_BYTES: usize = 128;
const MAX_HEX_BYTES: usize = MAX_LEASE_ID_BYTES * 4 + 4; // headroom for the oversized-id check
const MAX_MOUNT_BYTES: usize = 128;
const MAX_MOUNT_SEGMENTS: usize = 8;
const MAX_TTL: Duration = Duration::from_secs(86_400);
const MIN_INITIAL_TTL: Duration = Duration::from_secs(1);
const MAX_INITIAL_TTL: Duration = Duration::from_secs(3_600);

const KIND_REQUEST: &str = "vault_lease_request";
const KIND_RESPONSE: &str = "vault_lease_response";
const KIND_RENEW_REQUEST: &str = "vault_lease_renew";
const KIND_RENEW_RESPONSE: &str = "vault_lease_renew_response";
const KIND_REVOKE_REQUEST: &str = "vault_lease_revoke";
const KIND_REVOKE_RESPONSE: &str = "vault_lease_revoke_response";
const KIND_ERROR: &str = "vault_lease_error";

/// The only protocol version this boundary speaks.
pub const PROTOCOL_VERSION: u16 = 1;

/// A fail-closed refusal class. Every refusal names its class (INV-013).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VaultError {
    InvalidConfig { reason: &'static str },
    InvalidRequest,
    MountMismatch,
    RoleMismatch,
    PurposeMismatch,
    ReferenceMismatch,
    DestinationMismatch,
    UnsupportedVersion,
    MalformedFrame,
    MalformedHex,
    OversizedBytes,
    UnboundedTtl,
    ZeroTtl,
    NotRenewable,
    LeaseExpired,
    LeaseRevoked,
    LeaseIdInUse,
    VaultUnavailable,
    VaultDenied,
    VaultPathNotFound,
}

impl VaultError {
    /// The refusal class named in the audit — mirrors [`VaultError`].
    pub fn denial_class(&self) -> DenyClass {
        match self {
            Self::InvalidConfig { .. } => DenyClass::InvalidConfig,
            Self::InvalidRequest => DenyClass::InvalidRequest,
            Self::MountMismatch => DenyClass::MountMismatch,
            Self::RoleMismatch => DenyClass::RoleMismatch,
            Self::PurposeMismatch => DenyClass::PurposeMismatch,
            Self::ReferenceMismatch => DenyClass::ReferenceMismatch,
            Self::DestinationMismatch => DenyClass::DestinationMismatch,
            Self::UnsupportedVersion => DenyClass::UnsupportedVersion,
            Self::MalformedFrame => DenyClass::MalformedFrame,
            Self::MalformedHex => DenyClass::MalformedHex,
            Self::OversizedBytes => DenyClass::OversizedBytes,
            Self::UnboundedTtl => DenyClass::UnboundedTtl,
            Self::ZeroTtl => DenyClass::ZeroTtl,
            Self::NotRenewable => DenyClass::NotRenewable,
            Self::LeaseExpired => DenyClass::LeaseExpired,
            Self::LeaseRevoked => DenyClass::LeaseRevoked,
            Self::LeaseIdInUse => DenyClass::LeaseIdInUse,
            Self::VaultUnavailable => DenyClass::VaultUnavailable,
            Self::VaultDenied => DenyClass::VaultDenied,
            Self::VaultPathNotFound => DenyClass::VaultPathNotFound,
        }
    }
}

impl std::fmt::Display for VaultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidConfig { reason } => write!(f, "invalid vault role config: {reason}"),
            Self::InvalidRequest => write!(f, "the vault lease request is structurally invalid"),
            Self::MountMismatch => write!(f, "the mount does not exactly match the approval"),
            Self::RoleMismatch => write!(f, "the role does not exactly match the approval"),
            Self::PurposeMismatch => write!(f, "the purpose does not exactly match the approval"),
            Self::ReferenceMismatch => {
                write!(f, "the reference does not exactly match the approval")
            }
            Self::DestinationMismatch => {
                write!(f, "the destination does not exactly match the approval")
            }
            Self::UnsupportedVersion => {
                write!(f, "the vault protocol version is not supported")
            }
            Self::MalformedFrame => {
                write!(f, "the vault frame is not a canonical bounded frame")
            }
            Self::MalformedHex => write!(f, "the lease id is not well-formed hex"),
            Self::OversizedBytes => write!(f, "the lease id exceeds the approved size"),
            Self::UnboundedTtl => write!(f, "the reported ttl exceeds the approved maximum"),
            Self::ZeroTtl => write!(f, "the reported ttl is not positive"),
            Self::NotRenewable => write!(f, "the lease is not renewable"),
            Self::LeaseExpired => write!(f, "the lease has expired"),
            Self::LeaseRevoked => write!(f, "the lease id is revoked"),
            Self::LeaseIdInUse => write!(f, "the lease id is already in use"),
            Self::VaultUnavailable => write!(f, "vault reported unavailability"),
            Self::VaultDenied => write!(f, "vault denied the lease"),
            Self::VaultPathNotFound => write!(f, "vault reported the path is not found"),
        }
    }
}

impl std::error::Error for VaultError {}

/// Audit reason class — mirrors [`VaultError`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DenyClass {
    Permitted,
    InvalidConfig,
    InvalidRequest,
    MountMismatch,
    RoleMismatch,
    PurposeMismatch,
    ReferenceMismatch,
    DestinationMismatch,
    UnsupportedVersion,
    MalformedFrame,
    MalformedHex,
    OversizedBytes,
    UnboundedTtl,
    ZeroTtl,
    NotRenewable,
    LeaseExpired,
    LeaseRevoked,
    LeaseIdInUse,
    VaultUnavailable,
    VaultDenied,
    VaultPathNotFound,
}

/// Whether an external effect occurred for this request, in the same spirit
/// as #28's outcome vocabulary (INV-014): admission denials never reached
/// Vault; `Dispatched` means a frame was handed out; `Granted`/`Renewed`/
/// `Revoked` are completed lifecycle events; `ResponseRejected` means the
/// frame was handed out but Vault's response was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// Denied before any Vault activity: no side effect.
    NoSideEffect,
    /// The request frame was handed to Vault (exactly one send).
    Dispatched,
    /// The frame was handed out but the response was refused or Vault failed.
    ResponseRejected,
    /// The lease was granted: exactly one effect.
    Granted,
    /// The lease was renewed: exactly one effect.
    Renewed,
    /// The revoke frame was dispatched and Vault's answer was validated; the
    /// id is recorded and the handle is dead. Exactly one effect.
    Revoked,
}

/// Allow/deny for the audit trail.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Allow,
    Deny,
}

/// A Vault mount path: 1..=`MAX_MOUNT_BYTES` ASCII bytes of 1..=
/// `MAX_MOUNT_SEGMENTS` non-empty `/`-separated segments. Segments follow the
/// repository identifier discipline (alphanumeric ends; alphanumerics, `.`,
/// `_`, `-`; no consecutive dots). Case-sensitive; never normalized.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct MountPath {
    path: String,
}

impl MountPath {
    pub fn new(path: impl AsRef<str>) -> Result<Self, VaultError> {
        let path = path.as_ref().to_owned();
        if path.is_empty() || path.len() > MAX_MOUNT_BYTES {
            return Err(VaultError::InvalidRequest);
        }
        let segments = path.split('/');
        let mut count = 0usize;
        for segment in segments {
            count += 1;
            if count > MAX_MOUNT_SEGMENTS {
                return Err(VaultError::InvalidRequest);
            }
            if segment.is_empty()
                || crate::authority::Workload::new(segment).is_err()
                || segment.len() > MAX_MOUNT_BYTES
            {
                return Err(VaultError::InvalidRequest);
            }
        }
        Ok(Self { path })
    }

    pub fn as_str(&self) -> &str {
        &self.path
    }
}

/// The host-owned, approved Vault role — the request's ground truth.
///
/// Created only through `new`, which keeps the unclaimed fields out of the
/// caller's hands; direct construction bypasses the checks:
/// ```compile_fail
/// use sovereign::vault::VaultRoleConfig;
/// let _ = VaultRoleConfig {
///     allocation: unimplemented!(),
///     mount: unimplemented!(),
///     role: unimplemented!(),
///     initial_ttl: std::time::Duration::from_secs(0),
///     max_ttl: std::time::Duration::from_secs(0),
/// };
/// ```
#[derive(Clone, Debug)]
pub struct VaultRoleConfig {
    allocation: SecretAllocation,
    mount: MountPath,
    role: ScopeRef,
    initial_ttl: Duration,
    max_ttl: Duration,
}

impl VaultRoleConfig {
    /// The host builds this from a validated allocation plus the mount and
    /// role it owns. TTL bounds are host-owned: `initial_ttl` is in
    /// 1s..=1h and `max_ttl` is in `initial_ttl..=24h`.
    pub fn new(
        allocation: SecretAllocation,
        mount: MountPath,
        role: &str,
        initial_ttl: Duration,
        max_ttl: Duration,
    ) -> Result<Self, VaultError> {
        let role = ScopeRef::new(role).map_err(|_| VaultError::InvalidConfig {
            reason: "role must be a validated scope token",
        })?;
        if initial_ttl < MIN_INITIAL_TTL || initial_ttl > MAX_INITIAL_TTL {
            return Err(VaultError::InvalidConfig {
                reason: "initial_ttl must be in 1s..=1h",
            });
        }
        if max_ttl < initial_ttl || max_ttl > MAX_TTL {
            return Err(VaultError::InvalidConfig {
                reason: "max_ttl must be in initial_ttl..=24h",
            });
        }
        Ok(Self {
            allocation,
            mount,
            role,
            initial_ttl,
            max_ttl,
        })
    }

    pub fn allocation(&self) -> &SecretAllocation {
        &self.allocation
    }

    pub fn mount(&self) -> &MountPath {
        &self.mount
    }

    pub fn role(&self) -> &ScopeRef {
        &self.role
    }

    pub fn initial_ttl(&self) -> Duration {
        self.initial_ttl
    }

    pub fn max_ttl(&self) -> Duration {
        self.max_ttl
    }
}

/// Guest-declared lease request. The guest never supplies the final frame and
/// never selects the mount, role, reference or destination.
#[derive(Clone, Debug)]
pub struct VaultLeaseRequest {
    purpose: String,
    mount: String,
    role: String,
    reference: String,
    destination_host: String,
    destination_port: u16,
}

impl VaultLeaseRequest {
    pub fn new(
        purpose: impl AsRef<str>,
        mount: impl AsRef<str>,
        role: impl AsRef<str>,
        reference: impl AsRef<str>,
        destination_host: impl AsRef<str>,
        destination_port: u16,
    ) -> Result<Self, VaultError> {
        let purpose = purpose.as_ref().to_owned();
        let mount = mount.as_ref().to_owned();
        let role = role.as_ref().to_owned();
        let reference = reference.as_ref().to_owned();
        let destination_host = destination_host.as_ref().to_owned();
        // The request shape must be structurally well-formed even though its
        // values are untrusted: bounded tokens and a bounded, non-empty host.
        if !valid_request_shape(&purpose, &mount, &role, &reference, &destination_host) {
            return Err(VaultError::InvalidRequest);
        }
        Ok(Self {
            purpose,
            mount,
            role,
            reference,
            destination_host,
            destination_port,
        })
    }

    pub fn purpose(&self) -> &str {
        &self.purpose
    }

    pub fn mount(&self) -> &str {
        &self.mount
    }

    pub fn role(&self) -> &str {
        &self.role
    }

    pub fn reference(&self) -> &str {
        &self.reference
    }

    pub fn destination_host(&self) -> &str {
        &self.destination_host
    }

    pub fn destination_port(&self) -> u16 {
        self.destination_port
    }
}

fn valid_request_shape(
    purpose: &str,
    mount: &str,
    role: &str,
    reference: &str,
    host: &str,
) -> bool {
    [purpose, mount, role, reference]
        .iter()
        .all(|v| !v.is_empty() && v.len() <= 128)
        && !host.is_empty()
        && host.len() <= 253
}

/// Built request frame — the bounded bytes the host hands to Vault.
#[derive(Serialize)]
struct RequestFrame<'a> {
    v: u16,
    kind: &'static str,
    mount: &'a str,
    role: &'a str,
    purpose: &'a str,
    reference: &'a str,
    dest_host: &'a str,
    dest_port: u16,
    initial_ttl_ms: u64,
}

/// Built renewal request frame. The lease id is Vault's own handle and is
/// only ever sent to Vault — never to the guest, never into an audit.
#[derive(Serialize)]
struct RenewRequestFrame<'a> {
    v: u16,
    kind: &'static str,
    mount: &'a str,
    role: &'a str,
    lease_id_hex: &'a str,
    ttl_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResponseFrame {
    kind: String,
    v: u16,
    mount: String,
    role: String,
    purpose: String,
    reference: String,
    lease_id_hex: String,
    ttl_ms: u64,
    renewable: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RenewResponseFrame {
    kind: String,
    v: u16,
    mount: String,
    role: String,
    lease_id_hex: String,
    ttl_ms: u64,
    renewable: bool,
}

/// Built revoke request frame. Like renewal, the lease id is Vault's own
/// handle and is only ever sent to Vault.
#[derive(Serialize)]
struct RevokeRequestFrame<'a> {
    v: u16,
    kind: &'static str,
    mount: &'a str,
    role: &'a str,
    lease_id_hex: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeResponseFrame {
    kind: String,
    v: u16,
    mount: String,
    role: String,
    lease_id_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ErrorResponseFrame {
    kind: String,
    v: u16,
    mount: String,
    role: String,
    error: VaultFailureKind,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum VaultFailureKind {
    Unavailable,
    Denied,
    NotFound,
}

fn hex_decode(hex: &str) -> Result<Vec<u8>, VaultError> {
    if hex.is_empty() || hex.len() > MAX_HEX_BYTES || !hex.len().is_multiple_of(2) {
        return Err(VaultError::MalformedHex);
    }
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(VaultError::MalformedHex);
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    let (pairs, _tail) = hex.as_bytes().as_chunks::<2>();
    for pair in pairs {
        let high = (pair[0] as char)
            .to_ascii_lowercase()
            .to_digit(16)
            .ok_or(VaultError::MalformedHex)?;
        let low = (pair[1] as char)
            .to_ascii_lowercase()
            .to_digit(16)
            .ok_or(VaultError::MalformedHex)?;
        bytes.push((high * 16 + low) as u8);
    }
    Ok(bytes)
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The host-side lease. Single-owner; the host's dispatch/renew layer holds
/// it, the guest never observes it. `Debug` prints flags and expiry, never
/// the lease-id bytes, purpose payload or any secret material.
pub struct VaultLease {
    lease_id: Vec<u8>,
    purpose: String,
    mount: String,
    role: String,
    renewable: bool,
    issued_at: Instant,
    expires_at: Instant,
    max_expires_at: Instant,
}

impl VaultLease {
    /// The lease-id length in bytes — the only lease fact an operator sees.
    pub fn lease_id_len(&self) -> usize {
        self.lease_id.len()
    }

    pub fn purpose(&self) -> &str {
        &self.purpose
    }

    pub fn mount(&self) -> &str {
        &self.mount
    }

    pub fn role(&self) -> &str {
        &self.role
    }

    pub fn renewable(&self) -> bool {
        self.renewable
    }

    pub fn issued_at(&self) -> Instant {
        self.issued_at
    }

    pub fn expires_at(&self) -> Instant {
        self.expires_at
    }

    /// Whether the lease has expired at `now`. An expired lease is not used:
    /// renewal and any later lifecycle step deny with `LeaseExpired`.
    pub fn expired_at(&self, now: Instant) -> bool {
        now >= self.expires_at
    }
}

impl std::fmt::Debug for VaultLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the lease-id bytes, the purpose token value or any
        // payload material in debug output.
        f.debug_struct("VaultLease")
            .field("purpose", &self.purpose)
            .field("mount", &self.mount)
            .field("role", &self.role)
            .field("renewable", &self.renewable)
            .field(
                "lease_id_bytes",
                &format!("<{} bytes>", self.lease_id.len()),
            )
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .field("max_expires_at", &self.max_expires_at)
            .finish()
    }
}

/// Redacted audit record. No lease bytes, no reference, no guest payload
/// material (INV-013).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultAudit {
    purpose: String,
    mount: String,
    role: String,
    destination: String,
    decision: Decision,
    reason: DenyClass,
    outcome: Outcome,
}

impl VaultAudit {
    pub fn decision(&self) -> Decision {
        self.decision
    }

    pub fn reason(&self) -> DenyClass {
        self.reason
    }

    pub fn outcome(&self) -> Outcome {
        self.outcome
    }

    /// Redacted text for operators. Never contains lease bytes, the reference
    /// or any guest payload.
    pub fn redacted_summary(&self) -> String {
        format!(
            "purpose={} mount={} role={} destination={} decision={:?} reason={:?} outcome={:?}",
            self.purpose,
            self.mount,
            self.role,
            self.destination,
            self.decision,
            self.reason,
            self.outcome,
        )
    }
}

/// Result of the acquire request phase — no lease is granted yet.
#[derive(Debug)]
pub enum AcquireResult {
    /// The bounded request frame to hand to Vault.
    Requested { frame: Vec<u8>, audit: VaultAudit },
    Denied {
        audit: VaultAudit,
        error: VaultError,
    },
}

/// Result of the acquire response phase.
#[derive(Debug)]
pub enum AcquireOutcome {
    Granted {
        lease: VaultLease,
        audit: VaultAudit,
    },
    Denied {
        audit: VaultAudit,
        error: VaultError,
    },
}

/// Result of a renewal attempt. On `Extended` the caller's lease was updated
/// in place — it already holds the extended expiry; no duplicate handle is
/// ever created.
#[derive(Debug)]
pub enum RenewOutcome {
    Extended {
        audit: VaultAudit,
    },
    Denied {
        audit: VaultAudit,
        error: VaultError,
    },
}

/// Result of a revocation. The broker-level revoke is always accepted: it
/// records the id so the lifecycle can no longer extend that lease.
#[derive(Debug)]
pub enum RevokeOutcome {
    /// The revoke frame was dispatched, Vault's answer validated, the id
    /// recorded and the handle marked dead.
    Revoked { audit: VaultAudit },
    Denied {
        audit: VaultAudit,
        error: VaultError,
    },
}

/// The Vault lease broker. One instance owns exactly one approved
/// [`VaultRoleConfig`].
///
/// Created only through `new` — direct construction is impossible:
/// ```compile_fail
/// use sovereign::vault::VaultLeaseBroker;
/// fn build(config: sovereign::vault::VaultRoleConfig) {
///     let _ = VaultLeaseBroker {
///         config,
///         live: unimplemented!(),
///         revoked: unimplemented!(),
///         grants: 0,
///         renewals: 0,
///         revocations: 0,
///         vault_dispatches: 0,
///     };
/// }
/// ```
#[derive(Debug)]
pub struct VaultLeaseBroker {
    config: VaultRoleConfig,
    /// Currently live lease ids: a lease id is granted exactly once while
    /// live; Vault cannot lawfully issue the same id twice.
    live: HashSet<Vec<u8>>,
    /// Revoked lease ids: renewal, revocation and re-grant reusing one of
    /// these fails closed.
    revoked: HashSet<Vec<u8>>,
    grants: u64,
    renewals: u64,
    revocations: u64,
    vault_dispatches: u64,
}

impl VaultLeaseBroker {
    pub fn new(config: VaultRoleConfig) -> Self {
        Self {
            config,
            live: HashSet::new(),
            revoked: HashSet::new(),
            grants: 0,
            renewals: 0,
            revocations: 0,
            vault_dispatches: 0,
        }
    }

    pub fn config(&self) -> &VaultRoleConfig {
        &self.config
    }

    /// Lifecycle counters, exactly once per completed event; denials never
    /// change them.
    pub fn grants(&self) -> u64 {
        self.grants
    }

    pub fn renewals(&self) -> u64 {
        self.renewals
    }

    pub fn revocations(&self) -> u64 {
        self.revocations
    }

    /// Request frames actually handed to Vault (grant, renew and revoke
    /// requests — exactly one per dispatch).
    pub fn vault_dispatches(&self) -> u64 {
        self.vault_dispatches
    }

    /// Phase 1: validate the guest request against the approval and build the
    /// request frame. On denial, no frame is built and no effect is recorded.
    /// The clock is injected so expiry paths are exactly testable.
    pub fn begin_acquire(&mut self, request: &VaultLeaseRequest) -> AcquireResult {
        let deny = |error: VaultError| AcquireResult::Denied {
            audit: self.audit(Decision::Deny, error.denial_class(), Outcome::NoSideEffect),
            error,
        };

        // Exact-match discipline: mount, role, purpose, reference,
        // destination — the guest never picks any of them.
        if request.mount() != self.config.mount.as_str() {
            return deny(VaultError::MountMismatch);
        }
        if request.role() != self.config.role.as_str() {
            return deny(VaultError::RoleMismatch);
        }
        if request.purpose() != self.config.allocation.purpose().as_str() {
            return deny(VaultError::PurposeMismatch);
        }
        if request.reference() != self.config.allocation.reference().as_str() {
            return deny(VaultError::ReferenceMismatch);
        }
        let guest_destination =
            match Endpoint::new(request.destination_host(), request.destination_port()) {
                Ok(endpoint) => endpoint,
                Err(_) => return deny(VaultError::DestinationMismatch),
            };
        let allocation = self.config.allocation();
        if guest_destination.host() != allocation.destination().host()
            || guest_destination.port() != allocation.destination().port()
        {
            return deny(VaultError::DestinationMismatch);
        }

        // The guest cannot weaken any bound: ttl comes from the approval.
        let frame = match serde_json::to_vec(&RequestFrame {
            v: PROTOCOL_VERSION,
            kind: KIND_REQUEST,
            mount: self.config.mount.as_str(),
            role: self.config.role.as_str(),
            purpose: allocation.purpose().as_str(),
            reference: allocation.reference().as_str(),
            dest_host: allocation.destination().host(),
            dest_port: allocation.destination().port(),
            initial_ttl_ms: self.config.initial_ttl.as_millis() as u64,
        }) {
            Ok(frame) => frame,
            Err(_) => {
                return deny(VaultError::InvalidConfig {
                    reason: "the approval frame cannot be serialized",
                });
            }
        };
        if frame.len() > MAX_FRAME_BYTES {
            return deny(VaultError::InvalidConfig {
                reason: "the approval frame exceeds the bound",
            });
        }
        self.vault_dispatches += 1;
        let audit = self.audit(Decision::Allow, DenyClass::Permitted, Outcome::Dispatched);
        AcquireResult::Requested { frame, audit }
    }

    /// Phase 2: validate Vault's response frame. A valid response grants the
    /// host-side lease; an error frame or any malformed/mismatched frame
    /// denies with no fallback. The dispatch already happened, so the audit
    /// on denial is `ResponseRejected`, never `NoSideEffect`.
    pub fn complete_acquire(&mut self, response_frame: &[u8], now: Instant) -> AcquireOutcome {
        let deny = |error: VaultError| AcquireOutcome::Denied {
            audit: self.audit(
                Decision::Deny,
                error.denial_class(),
                Outcome::ResponseRejected,
            ),
            error,
        };

        if response_frame.is_empty() || response_frame.len() > MAX_FRAME_BYTES {
            return deny(VaultError::MalformedFrame);
        }
        // Two strict parses; at most one shape can match because both use
        // deny_unknown_fields with disjoint required fields.
        match serde_json::from_slice::<ResponseFrame>(response_frame) {
            Ok(response) => self.acquired(response, now),
            Err(_) => match serde_json::from_slice::<ErrorResponseFrame>(response_frame) {
                Ok(error) => {
                    // Vault's failure is authoritative — no fallback, no retry
                    // loop here. The caller may try again; nothing is poisoned.
                    match self.failure_class(error) {
                        Some(class) => deny(class),
                        None => deny(VaultError::MalformedFrame),
                    }
                }
                Err(_) => deny(VaultError::MalformedFrame),
            },
        }
    }

    /// Classify a strict Vault error frame. A frame that names a different
    /// version, kind, mount or role is not an authoriative answer to *this*
    /// request — it is refused as malformed, never interpreted as a failure
    /// to fall back on.
    fn failure_class(&self, error: ErrorResponseFrame) -> Option<VaultError> {
        if error.v != PROTOCOL_VERSION
            || error.kind != KIND_ERROR
            || error.mount != self.config.mount.as_str()
            || error.role != self.config.role.as_str()
        {
            return None;
        }
        match error.error {
            VaultFailureKind::Unavailable => Some(VaultError::VaultUnavailable),
            VaultFailureKind::Denied => Some(VaultError::VaultDenied),
            VaultFailureKind::NotFound => Some(VaultError::VaultPathNotFound),
        }
    }

    fn acquired(&mut self, response: ResponseFrame, now: Instant) -> AcquireOutcome {
        let deny = |error: VaultError| AcquireOutcome::Denied {
            audit: self.audit(
                Decision::Deny,
                error.denial_class(),
                Outcome::ResponseRejected,
            ),
            error,
        };

        let allocation = self.config.allocation();
        if response.v != PROTOCOL_VERSION {
            return deny(VaultError::UnsupportedVersion);
        }
        if response.kind != KIND_RESPONSE {
            return deny(VaultError::MalformedFrame);
        }
        // The response must describe the same approval — a lease for a
        // different mount, role, purpose or reference is never adopted.
        if response.mount != self.config.mount.as_str() {
            return deny(VaultError::MountMismatch);
        }
        if response.role != self.config.role.as_str() {
            return deny(VaultError::RoleMismatch);
        }
        if response.purpose != allocation.purpose().as_str() {
            return deny(VaultError::PurposeMismatch);
        }
        if response.reference != allocation.reference().as_str() {
            return deny(VaultError::ReferenceMismatch);
        }
        let lease_id = match hex_decode(&response.lease_id_hex) {
            Ok(bytes) => bytes,
            Err(_) => return deny(VaultError::MalformedHex),
        };
        if lease_id.is_empty() || lease_id.len() > MAX_LEASE_ID_BYTES {
            return deny(VaultError::OversizedBytes);
        }
        // A previously revoked lease id is never adopted as a fresh lease,
        // and neither is an id that is currently live: a lease id can carry
        // authority at Vault exactly once at a time, and two handles naming
        // the same id would let one revocation masquerade as two.
        if self.revoked.contains(&lease_id) {
            return deny(VaultError::LeaseRevoked);
        }
        if self.live.contains(&lease_id) {
            return deny(VaultError::LeaseIdInUse);
        }
        if response.ttl_ms == 0 {
            return deny(VaultError::ZeroTtl);
        }
        let ttl = Duration::from_millis(response.ttl_ms);
        if ttl > self.config.max_ttl {
            return deny(VaultError::UnboundedTtl);
        }
        // issued_at + max_ttl can overflow only beyond `Instant` extremes;
        // checked add keeps this panic-free.
        let max_expires_at = match now.checked_add(self.config.max_ttl) {
            Some(bound) => bound,
            None => return deny(VaultError::UnboundedTtl),
        };
        let expires_at = match now.checked_add(ttl) {
            Some(expires) if expires <= max_expires_at => expires,
            Some(_) => return deny(VaultError::UnboundedTtl),
            None => return deny(VaultError::UnboundedTtl),
        };
        self.grants += 1;
        let lease = VaultLease {
            lease_id,
            purpose: response.purpose,
            mount: response.mount,
            role: response.role,
            renewable: response.renewable,
            issued_at: now,
            expires_at,
            max_expires_at,
        };
        let audit = self.audit(Decision::Allow, DenyClass::Permitted, Outcome::Granted);
        self.live.insert(lease.lease_id.clone());
        AcquireOutcome::Granted { lease, audit }
    }

    /// Renew the lease: validate its lifecycle state, hand the renewal frame
    /// to Vault, and validate the response. On success the lease expiry is
    /// extended in place; on denial the lease is untouched. The clock is
    /// injected for exact expiry tests (e.g. renewing at exactly `expires_at`
    /// is already expired).
    pub fn renew(
        &mut self,
        lease: &mut VaultLease,
        response_frame: &[u8],
        now: Instant,
    ) -> RenewOutcome {
        fn denied(broker: &VaultLeaseBroker, outcome: Outcome, error: VaultError) -> RenewOutcome {
            RenewOutcome::Denied {
                audit: broker.audit(Decision::Deny, error.denial_class(), outcome),
                error,
            }
        }
        use denied as deny;

        // Fail closed on lifecycle state, before any frame is built. The
        // revoked record is the most specific denial: a revoked lease is dead
        // even if some stale flag still says renewable.
        if self.revoked.contains(&lease.lease_id) {
            // Reachable after `revoke`: the handle remains but the broker's
            // revocation record outlives it. No frame is built.
            return deny(&*self, Outcome::NoSideEffect, VaultError::LeaseRevoked);
        }
        if now >= lease.expires_at {
            // A renewal attempt after expiry: the request frame is a renew
            // frame only if handed out — here nothing is sent, Vault cannot
            // extend a lease past its expiry, and no effect occurs.
            return deny(&*self, Outcome::NoSideEffect, VaultError::LeaseExpired);
        }
        if !lease.renewable {
            return deny(&*self, Outcome::NoSideEffect, VaultError::NotRenewable);
        }

        let frame = match serde_json::to_vec(&RenewRequestFrame {
            v: PROTOCOL_VERSION,
            kind: KIND_RENEW_REQUEST,
            mount: lease.mount.as_str(),
            role: lease.role.as_str(),
            lease_id_hex: &hex_encode(&lease.lease_id),
            ttl_ms: self.config.initial_ttl.as_millis() as u64,
        }) {
            Ok(frame) => frame,
            Err(_) => return deny(&*self, Outcome::NoSideEffect, VaultError::MalformedFrame),
        };
        if frame.len() > MAX_FRAME_BYTES {
            return deny(&*self, Outcome::NoSideEffect, VaultError::MalformedFrame);
        }
        self.vault_dispatches += 1;

        let dispatch_happened = Outcome::ResponseRejected;
        if response_frame.is_empty() || response_frame.len() > MAX_FRAME_BYTES {
            return deny(&*self, dispatch_happened, VaultError::MalformedFrame);
        }
        let response = match serde_json::from_slice::<RenewResponseFrame>(response_frame) {
            Ok(response) => response,
            Err(_) => {
                // Vault could also fail at renewal; strict error frames deny.
                return match serde_json::from_slice::<ErrorResponseFrame>(response_frame) {
                    Ok(error) => match self.failure_class(error) {
                        Some(class) => deny(&*self, dispatch_happened, class),
                        None => deny(&*self, dispatch_happened, VaultError::MalformedFrame),
                    },
                    Err(_) => deny(&*self, dispatch_happened, VaultError::MalformedFrame),
                };
            }
        };

        if response.v != PROTOCOL_VERSION {
            return deny(&*self, dispatch_happened, VaultError::UnsupportedVersion);
        }
        if response.kind != KIND_RENEW_RESPONSE {
            return deny(&*self, dispatch_happened, VaultError::MalformedFrame);
        }
        if response.mount != lease.mount {
            return deny(&*self, dispatch_happened, VaultError::MountMismatch);
        }
        if response.role != lease.role {
            return deny(&*self, dispatch_happened, VaultError::RoleMismatch);
        }
        let renewed_id = match hex_decode(&response.lease_id_hex) {
            Ok(bytes) => bytes,
            Err(_) => return deny(&*self, dispatch_happened, VaultError::MalformedHex),
        };
        if renewed_id != lease.lease_id {
            return deny(&*self, dispatch_happened, VaultError::ReferenceMismatch);
        }
        if response.ttl_ms == 0 {
            return deny(&*self, dispatch_happened, VaultError::ZeroTtl);
        }
        let ttl = Duration::from_millis(response.ttl_ms);
        let max_expires_at = match lease.issued_at.checked_add(self.config.max_ttl) {
            Some(bound) => bound,
            None => return deny(&*self, dispatch_happened, VaultError::UnboundedTtl),
        };
        let expires_at = match now.checked_add(ttl) {
            Some(expires) if expires <= max_expires_at => expires,
            _ => return deny(&*self, dispatch_happened, VaultError::UnboundedTtl),
        };
        // Apply the extension in place; the same single handle now covers the
        // extended lease — no duplicate live handles exist.
        lease.renewable = response.renewable;
        lease.expires_at = expires_at;
        self.renewals += 1;
        let audit = self.audit(Decision::Allow, DenyClass::Permitted, Outcome::Renewed);
        RenewOutcome::Extended { audit }
    }

    /// Revoke the lease: build the revoke frame from the approved lease
    /// (the caller hands it to Vault), then validate Vault's response. On
    /// success the id is recorded as revoked, removed from the live set and
    /// the handle is marked dead — every later `renew` of, revoke request for
    /// or re-grant of that id denies before any dispatch. The clock is not
    /// involved: revocation is valid to request at any point of the lease's
    /// life, including past expiry.
    pub fn revoke(&mut self, lease: &mut VaultLease, response_frame: &[u8]) -> RevokeOutcome {
        fn denied(broker: &VaultLeaseBroker, outcome: Outcome, error: VaultError) -> RevokeOutcome {
            RevokeOutcome::Denied {
                audit: broker.audit(Decision::Deny, error.denial_class(), outcome),
                error,
            }
        }
        use denied as deny;

        // Fail closed on lifecycle state, before any frame is built.
        if self.revoked.contains(&lease.lease_id) {
            return deny(&*self, Outcome::NoSideEffect, VaultError::LeaseRevoked);
        }
        // The lease stays borrowed for the whole exchange; copy the id once
        // so the terminal bookkeeping below never moves out of the borrow.
        let lease_id = lease.lease_id.clone();

        let frame = match serde_json::to_vec(&RevokeRequestFrame {
            v: PROTOCOL_VERSION,
            kind: KIND_REVOKE_REQUEST,
            mount: lease.mount.as_str(),
            role: lease.role.as_str(),
            lease_id_hex: &hex_encode(&lease_id),
        }) {
            Ok(frame) => frame,
            Err(_) => return deny(&*self, Outcome::NoSideEffect, VaultError::MalformedFrame),
        };
        if frame.len() > MAX_FRAME_BYTES {
            return deny(&*self, Outcome::NoSideEffect, VaultError::MalformedFrame);
        }
        self.vault_dispatches += 1;

        let dispatch_happened = Outcome::ResponseRejected;
        if response_frame.is_empty() || response_frame.len() > MAX_FRAME_BYTES {
            return deny(&*self, dispatch_happened, VaultError::MalformedFrame);
        }
        let response = match serde_json::from_slice::<RevokeResponseFrame>(response_frame) {
            Ok(response) => response,
            Err(_) => {
                // Vault could also fail at revocation; strict error frames deny.
                return match serde_json::from_slice::<ErrorResponseFrame>(response_frame) {
                    Ok(error) => match self.failure_class(error) {
                        Some(class) => deny(&*self, dispatch_happened, class),
                        None => deny(&*self, dispatch_happened, VaultError::MalformedFrame),
                    },
                    Err(_) => deny(&*self, dispatch_happened, VaultError::MalformedFrame),
                };
            }
        };
        if response.v != PROTOCOL_VERSION {
            return deny(&*self, dispatch_happened, VaultError::UnsupportedVersion);
        }
        if response.kind != KIND_REVOKE_RESPONSE {
            return deny(&*self, dispatch_happened, VaultError::MalformedFrame);
        }
        if response.mount != lease.mount {
            return deny(&*self, dispatch_happened, VaultError::MountMismatch);
        }
        if response.role != lease.role {
            return deny(&*self, dispatch_happened, VaultError::RoleMismatch);
        }
        let revoked_id = match hex_decode(&response.lease_id_hex) {
            Ok(bytes) => bytes,
            Err(_) => return deny(&*self, dispatch_happened, VaultError::MalformedHex),
        };
        if revoked_id != lease_id {
            return deny(&*self, dispatch_happened, VaultError::ReferenceMismatch);
        }

        // Terminal: record the revocation and kill the local handle. A later
        // renew (dispatch), revoke (dispatch) or re-grant (adoption) of this
        // id all deny pre-dispatch via the revoked set.
        self.revoked.insert(lease_id);
        self.live.remove(&lease.lease_id);
        self.revocations += 1;
        lease.renewable = false;
        let audit = self.audit(Decision::Allow, DenyClass::Permitted, Outcome::Revoked);
        RevokeOutcome::Revoked { audit }
    }

    fn audit(&self, decision: Decision, reason: DenyClass, outcome: Outcome) -> VaultAudit {
        let allocation = self.config.allocation();
        VaultAudit {
            purpose: allocation.purpose().as_str().to_owned(),
            mount: self.config.mount.as_str().to_owned(),
            role: self.config.role.as_str().to_owned(),
            destination: format!(
                "{}:{}",
                allocation.destination().host(),
                allocation.destination().port()
            ),
            decision,
            reason,
            outcome,
        }
    }
}

/// The live wire: ONE transport the broker drives frame-by-frame. The
/// implementer is a process or channel that talks to the REAL Vault
/// server; the broker composes its exchanges over this seam instead of
/// a fabricated response (issue #291 tranche 3). A transport failure
/// is `VaultUnavailable` - there is no fallback, no retry loop and no
/// offline path.
pub trait VaultTransport {
    /// Dispatch one already-validated wire frame; return Vault's raw
    /// answer bytes for the broker to validate.
    fn exchange(&mut self, frame: &[u8]) -> Result<Vec<u8>, VaultError>;
}

impl VaultLeaseBroker {
    /// Live acquire: validate, dispatch the built REQUEST frame over
    /// the transport, validate the answer through the EXACT same
    /// response path as the two-phase acquire. Any transport failure
    /// denies with VaultUnavailable and NO side effect.
    pub fn live_acquire(
        &mut self,
        request: &VaultLeaseRequest,
        transport: &mut dyn VaultTransport,
        now: Instant,
    ) -> AcquireOutcome {
        match self.begin_acquire(request) {
            AcquireResult::Requested { frame, .. } => {
                let answer = match transport.exchange(&frame) {
                    Ok(answer) => answer,
                    Err(_) => {
                        return AcquireOutcome::Denied {
                            audit: self.audit(
                                Decision::Deny,
                                DenyClass::VaultUnavailable,
                                Outcome::Dispatched,
                            ),
                            error: VaultError::VaultUnavailable,
                        };
                    }
                };
                self.complete_acquire(&answer, now)
            }
            AcquireResult::Denied { audit, error } => AcquireOutcome::Denied { audit, error },
        }
    }

    /// The renewal dispatch wire frame for a live lease (the exact
    /// frame `renew` would carry): fail-closed pre-checks first.
    pub fn renew_dispatch(&self, lease: &VaultLease) -> Result<Vec<u8>, VaultError> {
        if self.revoked.contains(&lease.lease_id) {
            return Err(VaultError::LeaseRevoked);
        }
        if !lease.renewable() {
            return Err(VaultError::NotRenewable);
        }
        let frame = serde_json::to_vec(&RenewRequestFrame {
            v: PROTOCOL_VERSION,
            kind: KIND_RENEW_REQUEST,
            mount: lease.mount.as_str(),
            role: lease.role.as_str(),
            lease_id_hex: &hex_encode(&lease.lease_id),
            ttl_ms: self.config.initial_ttl.as_millis() as u64,
        })
        .map_err(|_| VaultError::MalformedFrame)?;
        if frame.len() > MAX_FRAME_BYTES {
            return Err(VaultError::MalformedFrame);
        }
        Ok(frame)
    }

    /// Live renewal: dispatch pre-checked frame, validate via `renew`.
    pub fn live_renew(
        &mut self,
        lease: &mut VaultLease,
        transport: &mut dyn VaultTransport,
        now: Instant,
    ) -> RenewOutcome {
        // The expiry gate is PRE-DISPATCH: a dead handle sends nothing
        // to the broker's transport, exactly like the revoked-door
        // check in renew_dispatch (live review LOW-1).
        if now >= lease.expires_at() {
            return RenewOutcome::Denied {
                audit: self.audit(
                    Decision::Deny,
                    DenyClass::LeaseExpired,
                    Outcome::NoSideEffect,
                ),
                error: VaultError::LeaseExpired,
            };
        }
        let frame = match self.renew_dispatch(lease) {
            Ok(frame) => frame,
            Err(error) => {
                return RenewOutcome::Denied {
                    audit: self.audit(Decision::Deny, error.denial_class(), Outcome::NoSideEffect),
                    error,
                };
            }
        };
        let answer = match transport.exchange(&frame) {
            Ok(answer) => answer,
            Err(_) => {
                return RenewOutcome::Denied {
                    audit: self.audit(
                        Decision::Deny,
                        DenyClass::VaultUnavailable,
                        Outcome::Dispatched,
                    ),
                    error: VaultError::VaultUnavailable,
                };
            }
        };
        self.renew(lease, &answer, now)
    }

    /// The revocation dispatch wire frame for a live lease.
    pub fn revoke_dispatch(&self, lease: &VaultLease) -> Result<Vec<u8>, VaultError> {
        if self.revoked.contains(&lease.lease_id) {
            return Err(VaultError::LeaseRevoked);
        }
        let frame = serde_json::to_vec(&RevokeRequestFrame {
            v: PROTOCOL_VERSION,
            kind: KIND_REVOKE_REQUEST,
            mount: lease.mount.as_str(),
            role: lease.role.as_str(),
            lease_id_hex: &hex_encode(&lease.lease_id),
        })
        .map_err(|_| VaultError::MalformedFrame)?;
        if frame.len() > MAX_FRAME_BYTES {
            return Err(VaultError::MalformedFrame);
        }
        Ok(frame)
    }

    /// Live revocation: dispatch pre-checked frame, validate via
    /// `revoke`.
    pub fn live_revoke(
        &mut self,
        lease: &mut VaultLease,
        transport: &mut dyn VaultTransport,
    ) -> RevokeOutcome {
        let frame = match self.revoke_dispatch(lease) {
            Ok(frame) => frame,
            Err(error) => {
                return RevokeOutcome::Denied {
                    audit: self.audit(Decision::Deny, error.denial_class(), Outcome::NoSideEffect),
                    error,
                };
            }
        };
        let answer = match transport.exchange(&frame) {
            Ok(answer) => answer,
            Err(_) => {
                return RevokeOutcome::Denied {
                    audit: self.audit(
                        Decision::Deny,
                        DenyClass::VaultUnavailable,
                        Outcome::Dispatched,
                    ),
                    error: VaultError::VaultUnavailable,
                };
            }
        };
        self.revoke(lease, &answer)
    }
}
