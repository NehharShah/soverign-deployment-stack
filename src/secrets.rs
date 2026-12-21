#![forbid(unsafe_code)]
//! Host-side secret-provider boundary (INV-001/003/005/010/012/013/014).
//!
//! The trusted-core stage between a validated request and an authorized,
//! short-lived host-only credential. The allocation is host-owned and pins
//! everything the guest is never allowed to choose: purpose, reference
//! (opaque), provider, account, exact destination and a bounded lifetime.
//! The guest declares a request; the host validates it against the allocation
//! and constructs the provider frame itself. The adapter performs no I/O — the
//! frames it hands out are bytes the caller writes onto the inherited socket/
//! pipe, exactly as the #27 decider adapter hands its frames out.
//!
//! What this guarantees by construction:
//!
//! - **Purpose/destination authorization before any credential call** — no
//!   frame is built (and no effect is recorded) unless purpose, reference,
//!   provider, account and destination all match the allocation exactly
//!   (#26's exact-match discipline).
//! - **Short-lived credential.** The provider response must report a positive
//!   expiry that does not exceed the allocation's lifetime. A response with
//!   a shorter expiry is honored; a response claiming a longer life is
//!   refused.
//! - **No credential in error/log/audit.** Credential bytes are returned only
//!   through an opaque host-side handle. Audits name purpose, destination,
//!   provider, account, decision, reason and expiry — never bytes, never the
//!   reference, never payloads.
//! - **Strict wire framing.** Request/response frames are strict JSON
//!   (`deny_unknown_fields`), size-bounded, versioned (`v: 1`). The guest never
//!   supplies the frame.
//! - Effects increment once per granted credential, never on denial.
//!
//! What is deliberately **not** done here: the external provider, the socket,
//! TLS termination and credential injection at dispatch — those are
//! transport-layer concerns. The frames are the contract; production wiring
//! hands them onto an inherited socket and authenticates the provider. Honest
//! status: DECLARED design with VERIFIED validation semantics; transport
//! remains UNKNOWN (INV-014).

use crate::authority::Workload;
use crate::connector::{CredentialRef, Endpoint};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

/// The only protocol version this boundary speaks.
pub const PROTOCOL_VERSION: u16 = 1;

const MAX_FRAME_BYTES: usize = 16384;
const MAX_CREDENTIAL_BYTES: usize = 4096;
const MAX_HEX_BYTES: usize = MAX_CREDENTIAL_BYTES * 4; // headroom for the oversized-bytes check
/// The lifetime cap for "short-lived": one day. Anything past it is not a
/// short-lived credential — and is refused at allocation construction.
const MAX_LIFETIME: Duration = Duration::from_secs(86_400);
const MIN_LIFETIME: Duration = Duration::from_millis(1);

const KIND_REQUEST: &str = "secret_request";
const KIND_RESPONSE: &str = "secret_response";

/// A fail-closed refusal class. Every refusal names its class (INV-013).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SecretError {
    InvalidConfig { reason: &'static str },
    InvalidRequest,
    PurposeMismatch,
    ReferenceMismatch,
    ProviderMismatch,
    AccountMismatch,
    DestinationMismatch,
    UnsupportedVersion,
    MalformedFrame,
    UnboundedExpiry,
    ExpiredCredential,
    MalformedHex,
    OversizedBytes,
}

impl SecretError {
    /// The refusal class named in the audit — mirrors `SecretError`, never
    /// echoing input values.
    pub fn denial_class(&self) -> DenyClass {
        match self {
            Self::InvalidConfig { .. } => DenyClass::InvalidConfig,
            Self::InvalidRequest => DenyClass::InvalidRequest,
            Self::PurposeMismatch => DenyClass::PurposeMismatch,
            Self::ReferenceMismatch => DenyClass::ReferenceMismatch,
            Self::ProviderMismatch => DenyClass::ProviderMismatch,
            Self::AccountMismatch => DenyClass::AccountMismatch,
            Self::DestinationMismatch => DenyClass::DestinationMismatch,
            Self::UnsupportedVersion => DenyClass::UnsupportedVersion,
            Self::MalformedFrame => DenyClass::MalformedFrame,
            Self::UnboundedExpiry => DenyClass::UnboundedExpiry,
            Self::ExpiredCredential => DenyClass::ExpiredCredential,
            Self::MalformedHex => DenyClass::MalformedHex,
            Self::OversizedBytes => DenyClass::OversizedBytes,
        }
    }
}

impl std::fmt::Display for SecretError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidConfig { reason } => write!(f, "invalid secret allocation: {reason}"),
            Self::InvalidRequest => write!(f, "the secret request is structurally invalid"),
            Self::PurposeMismatch => write!(f, "the purpose does not exactly match the allocation"),
            Self::ReferenceMismatch => write!(
                f,
                "the credential reference does not exactly match the allocation"
            ),
            Self::ProviderMismatch => {
                write!(f, "the provider does not exactly match the allocation")
            }
            Self::AccountMismatch => write!(f, "the account does not exactly match the allocation"),
            Self::DestinationMismatch => {
                write!(f, "the destination does not exactly match the allocation")
            }
            Self::UnsupportedVersion => {
                write!(f, "the secret provider protocol version is not supported")
            }
            Self::MalformedFrame => write!(
                f,
                "the secret provider frame is not a canonical bounded frame"
            ),
            Self::UnboundedExpiry => {
                write!(f, "the reported expiry does not fit the approved lifetime")
            }
            Self::ExpiredCredential => write!(f, "the reported expiry is not positive"),
            Self::MalformedHex => write!(f, "the credential bytes are not well-formed hex"),
            Self::OversizedBytes => write!(f, "the credential bytes exceed the approved size"),
        }
    }
}

impl std::error::Error for SecretError {}

/// Audit reason class — mirrors [`SecretError`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DenyClass {
    Permitted,
    InvalidConfig,
    InvalidRequest,
    PurposeMismatch,
    ReferenceMismatch,
    ProviderMismatch,
    AccountMismatch,
    DestinationMismatch,
    UnsupportedVersion,
    MalformedFrame,
    UnboundedExpiry,
    ExpiredCredential,
    MalformedHex,
    OversizedBytes,
}

/// Whether an external effect occurred for this request. Sounds are scoped:
/// `NoSideEffect` means the request never reached the provider; `Dispatched`
/// means the frame was handed out; `Granted` means a credential was granted;
/// `ResponseRejected` means the frame was handed out but the provider's
/// response was refused (the dispatch already happened — no further effect).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// Denied before any provider activity: no side effect.
    NoSideEffect,
    /// The request frame was handed to the provider (exactly one send).
    Dispatched,
    /// The request frame was handed out but the response was refused.
    ResponseRejected,
    /// The credential was granted and credentialed: exactly one effect.
    Granted,
}

/// Allow/deny for the audit trail.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Allow,
    Deny,
}

/// The purpose for which a credential is authorized. Mirrors the workload
/// token discipline (1..=128 ASCII bytes, alphanumeric ends, no consecutive
/// dots) so it cannot drift from the approved semantics.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScopeRef {
    name: Workload,
}

impl ScopeRef {
    pub fn new(name: impl AsRef<str>) -> Result<Self, SecretError> {
        let name = name.as_ref();
        if name.is_empty() || name.len() > 128 {
            return Err(SecretError::InvalidRequest);
        }
        let workload = Workload::new(name).map_err(|_| SecretError::InvalidRequest)?;
        Ok(Self { name: workload })
    }

    pub fn as_str(&self) -> &str {
        self.name.as_str()
    }
}

/// The host-owned, approved allocation — the request's ground truth.
///
/// Created only through `new`, which replaces the untrusted values with
/// validated ones — direct construction bypasses both checks:
/// ```compile_fail
/// use sovereign::secrets::SecretAllocation;
/// let _ = SecretAllocation { purpose: Default::default(), reference: Default::default(), provider: Default::default(), account: Default::default(), destination: Default::default(), lifetime: std::time::Duration::from_secs(60) };
/// ```
#[derive(Clone, Debug)]
pub struct SecretAllocation {
    purpose: ScopeRef,
    reference: CredentialRef,
    provider: ScopeRef,
    account: ScopeRef,
    destination: Endpoint,
    lifetime: Duration,
}

impl SecretAllocation {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        purpose: &str,
        reference: CredentialRef,
        provider: &str,
        account: &str,
        destination: Endpoint,
        lifetime: Duration,
    ) -> Result<Self, SecretError> {
        let purpose = ScopeRef::new(purpose).map_err(|_| SecretError::InvalidConfig {
            reason: "purpose must be a validated scope token",
        })?;
        let provider = ScopeRef::new(provider).map_err(|_| SecretError::InvalidConfig {
            reason: "provider must be a validated scope token",
        })?;
        let account = ScopeRef::new(account).map_err(|_| SecretError::InvalidConfig {
            reason: "account must be a validated scope token",
        })?;
        if lifetime < MIN_LIFETIME || lifetime > MAX_LIFETIME {
            return Err(SecretError::InvalidConfig {
                reason: "lifetime must be in 1ms..=24h",
            });
        }
        Ok(Self {
            purpose,
            reference,
            provider,
            account,
            destination,
            lifetime,
        })
    }

    pub fn purpose(&self) -> &ScopeRef {
        &self.purpose
    }

    pub fn reference(&self) -> &CredentialRef {
        &self.reference
    }

    pub fn provider(&self) -> &ScopeRef {
        &self.provider
    }

    pub fn account(&self) -> &ScopeRef {
        &self.account
    }

    pub fn destination(&self) -> &Endpoint {
        &self.destination
    }

    pub fn lifetime(&self) -> Duration {
        self.lifetime
    }
}

/// Guest-declared request. The guest never supplies the final frame.
#[derive(Clone, Debug)]
pub struct SecretRequest {
    purpose: String,
    reference: String,
    provider: String,
    account: String,
    destination_host: String,
    destination_port: u16,
}

impl SecretRequest {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        purpose: impl AsRef<str>,
        reference: impl AsRef<str>,
        provider: impl AsRef<str>,
        account: impl AsRef<str>,
        destination_host: impl AsRef<str>,
        destination_port: u16,
    ) -> Result<Self, SecretError> {
        let purpose = purpose.as_ref().to_owned();
        let reference = reference.as_ref().to_owned();
        let provider = provider.as_ref().to_owned();
        let account = account.as_ref().to_owned();
        let destination_host = destination_host.as_ref().to_owned();
        if !valid_request_shape(&purpose, &reference, &provider, &account, &destination_host) {
            return Err(SecretError::InvalidRequest);
        }
        // Same charset discipline as the allocation's CredentialRef.
        if CredentialRef::new(reference.as_str()).is_err() {
            return Err(SecretError::InvalidRequest);
        }
        Ok(Self {
            purpose,
            reference,
            provider,
            account,
            destination_host,
            destination_port,
        })
    }

    pub fn purpose(&self) -> &str {
        &self.purpose
    }

    pub fn reference(&self) -> &str {
        &self.reference
    }

    pub fn provider(&self) -> &str {
        &self.provider
    }

    pub fn account(&self) -> &str {
        &self.account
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
    reference: &str,
    provider: &str,
    account: &str,
    host: &str,
) -> bool {
    [purpose, reference, provider, account]
        .iter()
        .all(|v| !v.is_empty())
        && purpose.len() <= 128
        && reference.len() <= 128
        && provider.len() <= 128
        && account.len() <= 128
        && !host.is_empty()
        && host.len() <= 253
}

/// Built request frame — the bounded bytes the host hands to the provider.
#[derive(Serialize)]
struct RequestFrame<'a> {
    v: u16,
    kind: &'static str,
    reference: &'a str,
    provider: &'a str,
    account: &'a str,
    purpose: &'a str,
    dest_host: &'a str,
    dest_port: u16,
    max_expiry_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResponseFrame {
    kind: String,
    v: u16,
    reference: String,
    provider: String,
    account: String,
    purpose: String,
    dest_host: String,
    dest_port: u16,
    expiry_ms: u64,
    bytes_hex: String,
}

fn pack_request(allocation: &SecretAllocation) -> Result<Vec<u8>, SecretError> {
    let frame = serde_json::to_vec(&RequestFrame {
        v: PROTOCOL_VERSION,
        kind: KIND_REQUEST,
        reference: allocation.reference().as_str(),
        provider: allocation.provider().as_str(),
        account: allocation.account().as_str(),
        purpose: allocation.purpose().as_str(),
        dest_host: allocation.destination().host(),
        dest_port: allocation.destination().port(),
        max_expiry_ms: allocation.lifetime().as_millis() as u64,
    })
    .map_err(|_| SecretError::InvalidConfig {
        reason: "the allocation frame cannot be serialized",
    })?;
    if frame.len() > MAX_FRAME_BYTES {
        return Err(SecretError::InvalidConfig {
            reason: "the allocation frame exceeds the bound",
        });
    }
    Ok(frame)
}

fn hex_decode(hex: &str) -> Result<Vec<u8>, SecretError> {
    if hex.is_empty() || hex.len() > MAX_HEX_BYTES || !hex.len().is_multiple_of(2) {
        return Err(SecretError::MalformedHex);
    }
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(SecretError::MalformedHex);
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    let (pairs, _tail) = hex.as_bytes().as_chunks::<2>();
    for pair in pairs {
        let high = (pair[0] as char)
            .to_ascii_lowercase()
            .to_digit(16)
            .ok_or(SecretError::MalformedHex)?;
        let low = (pair[1] as char)
            .to_ascii_lowercase()
            .to_digit(16)
            .ok_or(SecretError::MalformedHex)?;
        bytes.push((high * 16 + low) as u8);
    }
    Ok(bytes)
}

/// The lease for one admitted request. Consumed by `finalize_credential`; a
/// leaked lease is untracked — the provider is the enforcement, not the
/// adapter. Not cloneable.
#[derive(Debug)]
pub struct SecretLease {
    frame: Vec<u8>,
}

impl SecretLease {
    /// The bounded frame bytes to hand to the secret provider.
    pub fn frame(&self) -> &[u8] {
        &self.frame
    }
}

/// The host-side credential returned by the provider. The reference, provider,
/// account and purpose are already vetted; the bytes never leave this handle.
/// A `Clone` copy duplicates credential bytes in memory — treat this handle as
/// single-consumer (dispatch reads it once and drops it) when the transport
/// wiring lands.
#[derive(Clone)]
pub struct HostCredential {
    bytes: Vec<u8>,
    purpose: String,
    destination: Endpoint,
    expires_at: Instant,
    provider: String,
    account: String,
}

impl HostCredential {
    pub fn purpose(&self) -> &str {
        &self.purpose
    }

    pub fn destination(&self) -> &Endpoint {
        &self.destination
    }

    pub fn expires_at(&self) -> Instant {
        self.expires_at
    }

    pub fn provider(&self) -> &str {
        &self.provider
    }

    pub fn account(&self) -> &str {
        &self.account
    }

    /// The credential bytes — host-side only, never logged, never buffered in
    /// audits. The dispatch layer reads this; tests assert it is never
    /// echoed.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Whether this credential has expired (never to be used past this point).
    pub fn expired(&self) -> bool {
        Instant::now() >= self.expires_at
    }
}

impl std::fmt::Debug for HostCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the credential bytes in debug output.
        f.debug_struct("HostCredential")
            .field("purpose", &self.purpose)
            .field("destination", &self.destination)
            .field("expires_at", &self.expires_at)
            .field("provider", &self.provider)
            .field("account", &self.account)
            .field("bytes", &format!("<{} bytes>", self.bytes.len()))
            .finish()
    }
}

/// Redacted audit record. No credential bytes, no reference, no guest payload
/// material (INV-013).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SecretAudit {
    purpose: String,
    destination: String,
    provider: String,
    account: String,
    decision: Decision,
    reason: DenyClass,
    outcome: Outcome,
}

impl SecretAudit {
    pub fn decision(&self) -> Decision {
        self.decision
    }

    pub fn reason(&self) -> DenyClass {
        self.reason
    }

    pub fn outcome(&self) -> Outcome {
        self.outcome
    }

    /// Redacted text for operators. Never contains credential bytes, the
    /// reference or any guest payload.
    pub fn redacted_summary(&self) -> String {
        format!(
            "purpose={} destination={} provider={} account={} decision={:?} reason={:?} outcome={:?}",
            self.purpose,
            self.destination,
            self.provider,
            self.account,
            self.decision,
            self.reason,
            self.outcome,
        )
    }
}

/// Result of admission — no credential is obtained yet.
#[derive(Debug)]
pub enum AdmitOutcome {
    Admitted {
        lease: SecretLease,
        audit: SecretAudit,
    },
    Denied {
        audit: SecretAudit,
        error: SecretError,
    },
}

/// Result of finalization — the credential is granted or refused.
#[derive(Debug)]
pub enum FinalizeOutcome {
    Granted {
        credential: HostCredential,
        audit: SecretAudit,
    },
    Denied {
        audit: SecretAudit,
        error: SecretError,
    },
}

/// The host-side secret-provider boundary. One instance owns one approved
/// allocation and a simulated effects counter (test seam — no live provider
/// here).
///
/// Created only through `new` — direct construction is impossible:
/// ```compile_fail
/// use sovereign::secrets::SecretProvider;
/// let _ = SecretProvider { allocation: sovereign::secrets::SecretAllocation::new("p", sovereign::connector::CredentialRef::new("cred:x").unwrap(), "provider", "account", sovereign::connector::Endpoint::new("api.example.com", 443).unwrap(), std::time::Duration::from_secs(60)).unwrap(), effects: 0 };
/// ```
#[derive(Debug)]
pub struct SecretProvider {
    allocation: SecretAllocation,
    effects: u64,
}

impl SecretProvider {
    pub fn new(allocation: SecretAllocation) -> Self {
        Self {
            allocation,
            effects: 0,
        }
    }

    pub fn allocation(&self) -> &SecretAllocation {
        &self.allocation
    }

    /// Simulated external effects dispatched: exactly one per credential grant.
    pub fn effects(&self) -> u64 {
        self.effects
    }

    /// Phase 1: validate the request against the allocation and build the
    /// request frame. On denial, no frame is built and no effect is recorded.
    pub fn request_credential(&mut self, request: &SecretRequest) -> AdmitOutcome {
        let deny = |error: SecretError| AdmitOutcome::Denied {
            audit: self.audit(Decision::Deny, error.denial_class(), Outcome::NoSideEffect),
            error,
        };

        // Exact-match discipline: purpose, reference, provider, account,
        // destination — the guest never picks any of them.
        if request.purpose() != self.allocation.purpose().as_str() {
            return deny(SecretError::PurposeMismatch);
        }
        let guest_destination =
            match Endpoint::new(request.destination_host(), request.destination_port()) {
                Ok(endpoint) => endpoint,
                Err(_) => return deny(SecretError::DestinationMismatch),
            };
        if guest_destination.host() != self.allocation.destination().host()
            || guest_destination.port() != self.allocation.destination().port()
        {
            return deny(SecretError::DestinationMismatch);
        }
        if request.reference() != self.allocation.reference().as_str() {
            return deny(SecretError::ReferenceMismatch);
        }
        if request.provider() != self.allocation.provider().as_str() {
            return deny(SecretError::ProviderMismatch);
        }
        if request.account() != self.allocation.account().as_str() {
            return deny(SecretError::AccountMismatch);
        }

        // The guest cannot weaken the lifetime: the bound comes from the
        // allocation, not from the request.
        let frame = match pack_request(&self.allocation) {
            Ok(frame) => frame,
            Err(error) => return deny(error),
        };
        let lease = SecretLease { frame };
        let audit = self.audit(Decision::Allow, DenyClass::Permitted, Outcome::Dispatched);
        AdmitOutcome::Admitted { lease, audit }
    }

    /// Phase 2: validate the provider's response frame. A valid allow returns
    /// the host-side credential; any other outcome denies with no effect.
    /// The response was never trusted — the dispatch already happened, so the
    /// audit is `ResponseRejected`, never `NoSideEffect`.
    pub fn finalize_credential(
        &mut self,
        _lease: SecretLease,
        response_frame: &[u8],
    ) -> FinalizeOutcome {
        let deny = |error: SecretError| FinalizeOutcome::Denied {
            audit: self.audit(
                Decision::Deny,
                error.denial_class(),
                Outcome::ResponseRejected,
            ),
            error,
        };

        let response = match parse_response(response_frame) {
            Ok(r) => r,
            Err(error) => return deny(error),
        };

        if response.v != PROTOCOL_VERSION {
            return deny(SecretError::UnsupportedVersion);
        }
        if response.kind != KIND_RESPONSE {
            return deny(SecretError::MalformedFrame);
        }

        // The response must describe the same allocation, byte-for-byte.
        if response.reference != self.allocation.reference().as_str() {
            return deny(SecretError::ReferenceMismatch);
        }
        if response.provider != self.allocation.provider().as_str() {
            return deny(SecretError::ProviderMismatch);
        }
        if response.account != self.allocation.account().as_str() {
            return deny(SecretError::AccountMismatch);
        }
        if response.purpose != self.allocation.purpose().as_str() {
            return deny(SecretError::PurposeMismatch);
        }
        if response.dest_host != self.allocation.destination().host()
            || response.dest_port != self.allocation.destination().port()
        {
            return deny(SecretError::DestinationMismatch);
        }

        let max_expiry_ms = self.allocation.lifetime().as_millis() as u64;
        if response.expiry_ms == 0 {
            return deny(SecretError::ExpiredCredential);
        }
        if response.expiry_ms > max_expiry_ms {
            return deny(SecretError::UnboundedExpiry);
        }

        let bytes = match hex_decode(&response.bytes_hex) {
            Ok(bytes) => bytes,
            Err(error) => return deny(error),
        };
        if bytes.len() > MAX_CREDENTIAL_BYTES {
            return deny(SecretError::OversizedBytes);
        }

        // The allocation destination is valid by construction; the response
        // fields were validated to match it above — but never panic on this
        // path. Any malformed rebuild is refused as DestinationMismatch.
        let destination = match Endpoint::new(response.dest_host.as_str(), response.dest_port) {
            Ok(destination) => destination,
            Err(_) => {
                return deny(SecretError::DestinationMismatch);
            }
        };
        self.effects += 1;
        let now = Instant::now();
        let credential = HostCredential {
            bytes,
            purpose: response.purpose,
            destination,
            expires_at: now + Duration::from_millis(response.expiry_ms),
            provider: response.provider,
            account: response.account,
        };
        let audit = self.audit(Decision::Allow, DenyClass::Permitted, Outcome::Granted);
        FinalizeOutcome::Granted { credential, audit }
    }

    fn audit(&self, decision: Decision, reason: DenyClass, outcome: Outcome) -> SecretAudit {
        SecretAudit {
            purpose: self.allocation.purpose().as_str().to_owned(),
            destination: format!(
                "{}:{}",
                self.allocation.destination().host(),
                self.allocation.destination().port()
            ),
            provider: self.allocation.provider().as_str().to_owned(),
            account: self.allocation.account().as_str().to_owned(),
            decision,
            reason,
            outcome,
        }
    }
}

fn parse_response(frame: &[u8]) -> Result<ResponseFrame, SecretError> {
    if frame.is_empty() || frame.len() > MAX_FRAME_BYTES {
        return Err(SecretError::MalformedFrame);
    }
    let response = match serde_json::from_slice::<ResponseFrame>(frame) {
        Ok(r) => r,
        Err(_) => return Err(SecretError::MalformedFrame),
    };
    Ok(response)
}
