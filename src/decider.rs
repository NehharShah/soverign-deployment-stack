#![forbid(unsafe_code)]
//! Restricted external decider adapter (INV-001/002/005/008/009/010/014).
//!
//! The trusted-core seam between the host and an external policy process. The
//! adapter owns the **versioned framing and fail-closed state machine** — it
//! does not own a socket: the bounded frames it hands to the caller are bytes
//! the caller writes onto the inherited socket/pipe (srt-proxy's inherited-FD
//! design), and the verdict frame comes back from the decider. Nothing in this
//! module performs I/O.
//!
//! What this guarantees by construction:
//!
//! - **Versioned hello.** The adapter builds the hello frame; the decider's
//!   ack is strict-parsed (version, kind, unknown fields, garbage all denied).
//!   Any refusal permanently refuses the session (`Refused`); re-negotiation
//!   is not allowed (fail closed).
//! - **Verdict precedes dispatch.** A valid verdict is required before any
//!   external effect; the effects counter increments once per allowed verdict.
//!   The adapter has no side channel.
//! - **Timeout.** A lease records its deadline at admission; completion after
//!   the deadline classifies `TimedOut` — never an allow.
//! - **Malformed / late verdicts.** A verdict frame fails the strict parser
//!   (`MalformedFrame`), carries the wrong version (`UnsupportedVersion`), has
//!   the wrong kind (`MalformedFrame`) or a different request id
//!   (`MismatchedVerdict`) — every one of those denies with no effect.
//! - **Backpressure.** Leases pin outstanding slots (bounded); admission at
//!   the bound denies with no frame written. A leaked lease pins its slot
//!   forever — the crash-style fail-closed behaviour: pending and future
//!   requests stay denied.
//!
//! What is deliberately **not** done here: the socket/pipe itself, the external
//! decider process, TLS termination, credential access and retries — those are
//! transport-layer concerns. The frames are the contract; production wiring
//! hands them onto an inherited socket and authenticates the decider. Honest
//! status: declared/contract-verified; transport remains UNKNOWN (INV-014).
//!
//! Audit records are redacted (INV-013): operation, resource, protocol
//! version, request id, decision, reason and outcome — never credential
//! bytes, never guest payloads, never response bodies.

use crate::authority::Resource;
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

/// The only protocol version this adapter speaks. Any other version is refused
/// permanently.
pub const PROTOCOL_VERSION: u16 = 1;

const MAX_FRAME_BYTES: usize = 4096;
const MAX_OPERATION_BYTES: usize = 128;
const MAX_REASON_BYTES: usize = 128;

/// An opaque fail-closed refusal class. Every refusal names its class (INV-013).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DeciderError {
    InvalidConfig {
        reason: &'static str,
    },
    InvalidRequest,
    Uninitialized,
    Refused,
    Backpressure,
    UnsupportedVersion,
    MalformedFrame,
    MismatchedVerdict,
    /// The decider's verdict explicitly said no. This is the decider's answer,
    /// not a protocol failure.
    DenyVerdict,
}

impl DeciderError {
    /// The refusal class named in the audit.
    pub fn denial_class(&self) -> DenyClass {
        match self {
            Self::InvalidConfig { .. } => DenyClass::InvalidConfig,
            Self::InvalidRequest => DenyClass::InvalidRequest,
            Self::Uninitialized => DenyClass::Uninitialized,
            Self::Refused => DenyClass::Refused,
            Self::Backpressure => DenyClass::Backpressure,
            Self::UnsupportedVersion => DenyClass::UnsupportedVersion,
            Self::MalformedFrame => DenyClass::MalformedFrame,
            Self::MismatchedVerdict => DenyClass::MismatchedVerdict,
            Self::DenyVerdict => DenyClass::DenyVerdict,
        }
    }
}

impl std::fmt::Display for DeciderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidConfig { reason } => write!(f, "invalid decider configuration: {reason}"),
            Self::InvalidRequest => write!(f, "the decider request is structurally invalid"),
            Self::Uninitialized => write!(f, "the decider session is not negotiated yet"),
            Self::Refused => write!(f, "the decider session was permanently refused"),
            Self::Backpressure => write!(
                f,
                "the outstanding-request bound is exhausted; no request is queued"
            ),
            Self::UnsupportedVersion => write!(f, "the decider protocol version is not supported"),
            Self::MalformedFrame => {
                write!(f, "the decider frame is not a canonical bounded frame")
            }
            Self::MismatchedVerdict => {
                write!(f, "the verdict does not belong to the outstanding request")
            }
            Self::DenyVerdict => write!(f, "the decider denied the request"),
        }
    }
}

impl std::error::Error for DeciderError {}

/// Audit reason class — mirrors [`DeciderError`] without echoing input values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DenyClass {
    Permitted,
    InvalidConfig,
    InvalidRequest,
    Uninitialized,
    Refused,
    Backpressure,
    UnsupportedVersion,
    MalformedFrame,
    MismatchedVerdict,
    Timeout,
    DenyVerdict,
}

/// Whether an external effect occurred for this request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// Denied before any transport activity: no side effect.
    NoSideEffect,
    /// Dispatched: a valid allow verdict was consumed (exactly one effect).
    Dispatched,
    /// The lease expired before a valid verdict arrived: no side effect.
    TimedOut,
}

/// Allow/deny for the audit trail.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Allow,
    Deny,
}

/// Versioned state machine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeciderState {
    /// No hello sent yet.
    Uninitialized,
    /// Hello frame sent; waiting for the decider's ack.
    AwaitingHello,
    /// Version negotiated; requests may start.
    Negotiated,
    /// Terminal refusal — everything denies from here on.
    Refused,
}

/// The configured fail-closed bounds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeciderConfig {
    max_outstanding: u32,
    deadline: Duration,
}

impl DeciderConfig {
    pub fn new(max_outstanding: u32, deadline: Duration) -> Result<Self, DeciderError> {
        if max_outstanding == 0 {
            return Err(DeciderError::InvalidConfig {
                reason: "max_outstanding must be positive",
            });
        }
        if deadline < Duration::from_millis(1) {
            return Err(DeciderError::InvalidConfig {
                reason: "deadline must be at least 1ms",
            });
        }
        Ok(Self {
            max_outstanding,
            deadline,
        })
    }

    pub fn max_outstanding(&self) -> u32 {
        self.max_outstanding
    }

    pub fn deadline(&self) -> Duration {
        self.deadline
    }
}

/// The request the host asks the decider to evaluate. The guest never supplies
/// the request frame; the host constructs it from the guest's capability
/// request and the approved resource.
#[derive(Clone, Debug)]
pub struct RequestSpec {
    operation: String,
    resource: Resource,
}

impl RequestSpec {
    pub fn new(operation: impl AsRef<str>, resource: Resource) -> Result<Self, DeciderError> {
        let operation = operation.as_ref().to_owned();
        if let Some(error) = shape_error(&operation) {
            return Err(error);
        }
        Ok(Self {
            operation,
            resource,
        })
    }

    pub fn operation(&self) -> &str {
        &self.operation
    }

    pub fn resource(&self) -> &Resource {
        &self.resource
    }
}

/// Structural shape shared by construction and admission — one rule, one place.
fn shape_error(operation: &str) -> Option<DeciderError> {
    if operation.is_empty()
        || operation.len() > MAX_OPERATION_BYTES
        || operation
            .bytes()
            .any(|b| !b.is_ascii_alphanumeric() && !matches!(b, b'.' | b'_' | b'-'))
    {
        return Some(DeciderError::InvalidRequest);
    }
    None
}

#[derive(Serialize)]
struct RequestFrame<'a> {
    v: u16,
    kind: &'static str,
    id: u64,
    op: &'a str,
    ns: &'a str,
    owner: &'a str,
    name: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AckFrame {
    kind: String,
    v: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerdictFrame {
    kind: String,
    v: u16,
    id: u64,
    allow: bool,
    reason: Option<String>,
}

fn pack_request(id: u64, request: &RequestSpec) -> Result<Vec<u8>, DeciderError> {
    let frame = serde_json::to_vec(&RequestFrame {
        v: PROTOCOL_VERSION,
        kind: "request",
        id,
        op: request.operation(),
        ns: request.resource().namespace(),
        owner: request.resource().owner(),
        name: request.resource().name(),
    })
    .map_err(|_| DeciderError::InvalidRequest)?;
    if frame.len() > MAX_FRAME_BYTES {
        return Err(DeciderError::InvalidRequest);
    }
    Ok(frame)
}

fn sanitize_reason(reason: &str) -> Option<String> {
    if reason.is_empty() || reason.len() > MAX_REASON_BYTES {
        return None;
    }
    for b in reason.as_bytes() {
        // Printable ASCII plus horizontal tab; no CR/LF or other control bytes.
        if !(*b == b'\t' || (0x20..=0x7e).contains(b)) {
            return None;
        }
    }
    Some(reason.to_owned())
}

/// The lease for one admitted request. Consumed by `complete_request`; leaked
/// leases pin the outstanding slot — fail closed. Not cloneable.
///
/// Created only by the adapter — direct construction is impossible:
/// ```compile_fail
/// use sovereign::decider::RequestLease;
/// let _ = RequestLease { id: 0, deadline: std::time::Instant::now(), operation: "x".into(), resource: sovereign::authority::Resource::new("ns", "owner", "name").unwrap(), frame: vec![] };
/// ```
#[derive(Debug)]
pub struct RequestLease {
    id: u64,
    deadline: Instant,
    operation: String,
    resource: Resource,
    frame: Vec<u8>,
}

impl RequestLease {
    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn operation(&self) -> &str {
        &self.operation
    }

    pub fn resource(&self) -> &Resource {
        &self.resource
    }

    /// The instant after which this lease is timed out.
    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    /// The bounded frame bytes to hand to the external decider transport.
    pub fn frame(&self) -> &[u8] {
        &self.frame
    }
}

/// Quote a free-text reason for the flat audit summary: JSON string encoding,
/// so spaces and `decision=`-like tokens cannot be misread by log parsers.
fn quote_reason(reason: Option<&str>) -> String {
    match reason {
        Some(r) => serde_json::to_string(r).unwrap_or_else(|_| "\"<invalid>\"".to_owned()),
        None => "<none>".to_owned(),
    }
}

/// Redacted audit record. No credential bytes, no payloads, no response
/// bodies (INV-013).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditRecord {
    operation: String,
    resource: String,
    protocol_version: u16,
    request_id: u64,
    decision: Decision,
    reason: DenyClass,
    sanitized_reason: Option<String>,
    outcome: Outcome,
}

impl AuditRecord {
    pub fn decision(&self) -> Decision {
        self.decision
    }

    pub fn reason(&self) -> DenyClass {
        self.reason
    }

    pub fn outcome(&self) -> Outcome {
        self.outcome
    }

    pub fn request_id(&self) -> u64 {
        self.request_id
    }

    pub fn protocol_version(&self) -> u16 {
        self.protocol_version
    }

    /// The sanitized decider reason, if any. Exposed as a structured field —
    /// consumers should prefer this to parsing the flat `redacted_summary`.
    pub fn sanitized_reason(&self) -> Option<&str> {
        self.sanitized_reason.as_deref()
    }

    /// Redacted text for operators. Never contains guest payloads or
    /// credential bytes; the sanitized reason is quoted (JSON string) so the
    /// free-text cannot confuse log parsers. Consumers that need the reason
    /// structurally should use `sanitized_reason` instead of parsing this.
    pub fn redacted_summary(&self) -> String {
        format!(
            "operation={} resource={} protocol_version={} request_id={} decision={:?} reason={:?} sanitized_reason={} outcome={:?}",
            self.operation,
            self.resource,
            self.protocol_version,
            self.request_id,
            self.decision,
            self.reason,
            quote_reason(self.sanitized_reason.as_deref()),
            self.outcome,
        )
    }
}

/// Result of a completed verdict exchange.
#[derive(Debug)]
pub enum RequestOutcome {
    Allowed {
        audit: AuditRecord,
    },
    Denied {
        audit: AuditRecord,
        error: DeciderError,
    },
    TimedOut {
        audit: AuditRecord,
    },
}

/// The fail-closed external decider adapter. One instance owns one approved
/// session, one bounded outstanding-request counter and a simulated effects
/// counter (test seam — no live socket here).
///
/// Created only through `new` — direct construction is impossible:
/// ```compile_fail
/// use sovereign::decider::ExternalDecider;
/// let _ = ExternalDecider { config: sovereign::decider::DeciderConfig::new(1, std::time::Duration::from_millis(1)).unwrap(), state: sovereign::decider::DeciderState::Uninitialized, outstanding: 0, next_id: 0, effects: 0 };
/// ```
#[derive(Debug)]
pub struct ExternalDecider {
    config: DeciderConfig,
    state: DeciderState,
    outstanding: u32,
    next_id: u64,
    effects: u64,
}

impl ExternalDecider {
    pub fn new(config: DeciderConfig) -> Self {
        Self {
            config,
            state: DeciderState::Uninitialized,
            outstanding: 0,
            next_id: 0,
            effects: 0,
        }
    }

    pub fn config(&self) -> &DeciderConfig {
        &self.config
    }

    pub fn state(&self) -> DeciderState {
        self.state
    }

    /// Simulated external effects dispatched: exactly one per allowed verdict.
    pub fn effects(&self) -> u64 {
        self.effects
    }

    pub fn in_flight(&self) -> u32 {
        self.outstanding
    }

    /// Builds the versioned hello frame. The host hands these exact bytes to
    /// the external decider; the session then progresses only after a valid
    /// ack (`finish_hello`). Calling again while a session exists refuses —
    /// re-negotiation is not allowed.
    pub fn hello(&mut self) -> Result<Vec<u8>, DeciderError> {
        if self.state != DeciderState::Uninitialized {
            return Err(DeciderError::Refused);
        }
        self.state = DeciderState::AwaitingHello;
        Ok(b"{\"kind\":\"hello\",\"v\":1}".to_vec())
    }

    /// Validates the decider's hello ack frame and moves the session to
    /// Negotiated. Any refusal is permanent (Refused) — re-negotiation is not
    /// allowed.
    pub fn finish_hello(&mut self, ack_frame: &[u8]) -> Result<(), DeciderError> {
        if self.state != DeciderState::AwaitingHello {
            return Err(DeciderError::Refused);
        }
        if ack_frame.is_empty() || ack_frame.len() > MAX_FRAME_BYTES {
            self.state = DeciderState::Refused;
            return Err(DeciderError::MalformedFrame);
        }
        let ack = match serde_json::from_slice::<AckFrame>(ack_frame) {
            Ok(ack) => ack,
            Err(_) => {
                self.state = DeciderState::Refused;
                return Err(DeciderError::MalformedFrame);
            }
        };
        if ack.v != PROTOCOL_VERSION {
            self.state = DeciderState::Refused;
            return Err(DeciderError::UnsupportedVersion);
        }
        if ack.kind != "hello_ack" {
            self.state = DeciderState::Refused;
            return Err(DeciderError::MalformedFrame);
        }
        self.state = DeciderState::Negotiated;
        Ok(())
    }

    /// Validate the request, check the bound and build the bounded request
    /// frame. On success the lease is returned — the caller writes `frame` to
    /// the decider socket, then calls `complete_request` with the verdict
    /// frame. On denial, no frame is built and no session state changes —
    /// fail closed.
    pub fn start_request(&mut self, request: &RequestSpec) -> Result<RequestLease, DeciderError> {
        if self.state != DeciderState::Negotiated {
            return Err(match self.state {
                DeciderState::Refused => DeciderError::Refused,
                _ => DeciderError::Uninitialized,
            });
        }
        if let Some(error) = shape_error(request.operation()) {
            return Err(error);
        }
        if self.outstanding >= self.config.max_outstanding {
            return Err(DeciderError::Backpressure);
        }
        if self.next_id == u64::MAX {
            return Err(DeciderError::Backpressure);
        }
        let id = self.next_id;
        let frame = pack_request(id, request)?;
        self.next_id += 1;
        self.outstanding += 1;
        let started = Instant::now();
        Ok(RequestLease {
            id,
            deadline: started + self.config.deadline,
            operation: request.operation().to_owned(),
            resource: request.resource().clone(),
            frame,
        })
    }

    /// Consume the lease and validate the verdict frame from the external
    /// decider. No effect is recorded until a valid allow verdict is consumed.
    pub fn complete_request(
        &mut self,
        lease: RequestLease,
        verdict_frame: &[u8],
    ) -> RequestOutcome {
        // The lease is consumed by value: a second completion cannot happen in
        // safe code. A zero slot would mean an invariant violation — make it
        // loud (debug) instead of saturating silently.
        debug_assert!(
            self.outstanding > 0,
            "completion must own an outstanding slot"
        );
        self.outstanding = self.outstanding.saturating_sub(1);
        let audit = |decision, reason, outcome, sanitized_reason| AuditRecord {
            operation: lease.operation().to_owned(),
            resource: format!(
                "{}/{}/{}",
                lease.resource().namespace(),
                lease.resource().owner(),
                lease.resource().name()
            ),
            protocol_version: PROTOCOL_VERSION,
            request_id: lease.id(),
            decision,
            reason,
            sanitized_reason,
            outcome,
        };

        // Deadline first: a late verdict is irrelevant — no effect, no dispatch.
        if Instant::now() > lease.deadline {
            let audit = audit(Decision::Deny, DenyClass::Timeout, Outcome::TimedOut, None);
            return RequestOutcome::TimedOut { audit };
        }

        let verdict = match parse_verdict(verdict_frame) {
            Ok(v) => v,
            Err(error) => {
                let audit = audit(
                    Decision::Deny,
                    error.denial_class(),
                    Outcome::NoSideEffect,
                    None,
                );
                return RequestOutcome::Denied { audit, error };
            }
        };

        // Wrong request id — the verdict belongs to a stale/mismatched request.
        // The audit must not carry the wrong frame's reason; only a verdict
        // that matches this lease may contribute a sanitized reason.
        if verdict.id != lease.id() {
            let error = DeciderError::MismatchedVerdict;
            let audit = audit(
                Decision::Deny,
                DenyClass::MismatchedVerdict,
                Outcome::NoSideEffect,
                None,
            );
            return RequestOutcome::Denied { audit, error };
        }

        if verdict.allow {
            self.effects = self.effects.saturating_add(1);
            let audit = audit(
                Decision::Allow,
                DenyClass::Permitted,
                Outcome::Dispatched,
                verdict.reason,
            );
            RequestOutcome::Allowed { audit }
        } else {
            let error = DeciderError::DenyVerdict;
            let audit = audit(
                Decision::Deny,
                DenyClass::DenyVerdict,
                Outcome::NoSideEffect,
                verdict.reason,
            );
            RequestOutcome::Denied { audit, error }
        }
    }
}

fn parse_verdict(frame: &[u8]) -> Result<ParsedVerdict, DeciderError> {
    if frame.is_empty() || frame.len() > MAX_FRAME_BYTES {
        return Err(DeciderError::MalformedFrame);
    }
    let verdict = match serde_json::from_slice::<VerdictFrame>(frame) {
        Ok(v) => v,
        Err(_) => return Err(DeciderError::MalformedFrame),
    };
    if verdict.v != PROTOCOL_VERSION {
        return Err(DeciderError::UnsupportedVersion);
    }
    if verdict.kind != "verdict" {
        return Err(DeciderError::MalformedFrame);
    }
    let reason = match verdict.reason {
        Some(r) => match sanitize_reason(&r) {
            Some(s) => Some(s),
            None => return Err(DeciderError::MalformedFrame),
        },
        None => None,
    };
    Ok(ParsedVerdict {
        id: verdict.id,
        allow: verdict.allow,
        reason,
    })
}

struct ParsedVerdict {
    id: u64,
    allow: bool,
    reason: Option<String>,
}
