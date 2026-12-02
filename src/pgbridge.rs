#![forbid(unsafe_code)]
//! PostgreSQL compatibility connector fixture (INV-001/003/005/010/012/013/014).
//!
//! A host-owned protocol gate for ordinary database clients: the guest
//! speaks the familiar Postgres `StartupMessage` against the local bridge,
//! the host authenticates the real upstream with host-held credentials and
//! the guest never receives a password. The capability narrows everything:
//!
//! - **Target/role override denies.** The guest's startup parameters are a
//!   whitelist of exactly `user` and `database`, byte-matched against the
//!   approval; any other parameter, any other value refuses
//!   (`RolePin`, `DatabasePin`, `ParamPolicy`).
//! - **Authentication downgrade denies.** Only SASL with `SCRAM-SHA-256`
//!   in the upstream mechanism list is accepted; a plaintext-password or
//!   MD5 solicitation refuses (`DowngradeRefused`) with no fallback —
//!   there is no plaintext-credentials code path anywhere in the module.
//! - **Connector outage denies.** An upstream that never answers or drops
//!   the connection denies with no retry and no substitute
//!   (`UpstreamUnavailable`); an `ErrorResponse` denies
//!   (`UpstreamDenied`).
//! - **Protocol discipline.** Wire protocol 3.0 only; `SSLRequest` refuses
//!   (`ProtocolRefused`); frames are strict, bounded, typed per Postgres
//!   wire format.
//! - **No password in guest surfaces (INV-003/013).** The guest-facing
//!   welcome frame is built from non-secret facts (AuthenticationOk,
//!   ParameterStatus of the *approved* db/role, ReadyForQuery) — upstream
//!   credentials never enter any frame, audit or error text.
//! - **Capability-bound (INV-005/010/012).** `authorize` requires the
//!   same `#30/#32/#33` `Lease`+spec-digest binding, expiry and account
//!   checks before any frame is emitted.
//!
//! Honest status (INV-014): frame validation and capability narrowing are
//! VERIFIED at the fixture level; the full SCRAM exchange and live
//! PostgreSQL behavior are UNKNOWN, and cleartext/MD5 upstream auth is
//! UNSUPPORTED.

use crate::connector::Endpoint;
use std::time::Duration;

/// Wire protocol 3.0 (196608 = 3 << 16).
pub const PROTOCOL_VERSION: u32 = 196_608;
/// Postgres `SSLRequest` magic code.
pub const SSL_REQUEST_CODE: u32 = 80_877_103;
/// `AuthenticationSASL` message code.
const AUTH_SASL_CODE: u8 = 10;
/// The only upstream auth mechanism this bridge relays.
pub const REQUIRED_MECHANISM: &str = "SCRAM-SHA-256";

const MAX_FRAME_BYTES: usize = 8192;
const MAX_PARAMS: usize = 8;
const MAX_VALUE_BYTES: usize = 128;

/// A fail-closed refusal class. Every refusal names its class (INV-013).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PgError {
    InvalidCapability { reason: &'static str },
    InvalidFrame,
    ProtocolRefused { detail: &'static str },
    RolePin,
    DatabasePin,
    ParamPolicy,
    LeaseExpired,
    CapabilityMismatch,
    DowngradeRefused,
    UpstreamDenied,
    UpstreamUnavailable,
}

impl PgError {
    /// The refusal class named in the audit — mirrors [`PgError`].
    pub fn denial_class(&self) -> DenyClass {
        match self {
            Self::InvalidCapability { .. } => DenyClass::InvalidCapability,
            Self::InvalidFrame => DenyClass::InvalidFrame,
            Self::ProtocolRefused { .. } => DenyClass::ProtocolRefused,
            Self::RolePin => DenyClass::RolePin,
            Self::DatabasePin => DenyClass::DatabasePin,
            Self::ParamPolicy => DenyClass::ParamPolicy,
            Self::LeaseExpired => DenyClass::LeaseExpired,
            Self::CapabilityMismatch => DenyClass::CapabilityMismatch,
            Self::DowngradeRefused => DenyClass::DowngradeRefused,
            Self::UpstreamDenied => DenyClass::UpstreamDenied,
            Self::UpstreamUnavailable => DenyClass::UpstreamUnavailable,
        }
    }

    /// Constant audit detail (never input-derived values).
    pub fn detail(&self) -> &'static str {
        match self {
            Self::InvalidCapability { reason } => reason,
            Self::InvalidFrame => "frame",
            Self::ProtocolRefused { detail } => detail,
            Self::RolePin => "role",
            Self::DatabasePin => "database",
            Self::ParamPolicy => "param",
            Self::LeaseExpired => "lease-expired",
            Self::CapabilityMismatch => "capability-mismatch",
            Self::DowngradeRefused => "downgrade",
            Self::UpstreamDenied => "upstream-denied",
            Self::UpstreamUnavailable => "upstream-unavailable",
        }
    }
}

impl std::fmt::Display for PgError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let class = match self {
            Self::InvalidCapability { .. } => "InvalidCapability",
            Self::InvalidFrame => "InvalidFrame",
            Self::ProtocolRefused { .. } => "ProtocolRefused",
            Self::RolePin => "RolePin",
            Self::DatabasePin => "DatabasePin",
            Self::ParamPolicy => "ParamPolicy",
            Self::LeaseExpired => "LeaseExpired",
            Self::CapabilityMismatch => "CapabilityMismatch",
            Self::DowngradeRefused => "DowngradeRefused",
            Self::UpstreamDenied => "UpstreamDenied",
            Self::UpstreamUnavailable => "UpstreamUnavailable",
        };
        write!(f, "{class} ({})", self.detail())
    }
}

impl std::error::Error for PgError {}

/// Audit reason class — mirrors [`PgError`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DenyClass {
    Permitted,
    InvalidCapability,
    InvalidFrame,
    ProtocolRefused,
    RolePin,
    DatabasePin,
    ParamPolicy,
    LeaseExpired,
    CapabilityMismatch,
    DowngradeRefused,
    UpstreamDenied,
    UpstreamUnavailable,
}

/// Allow/deny for the audit trail.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Allow,
    Deny,
}

/// Whether a session reached the upstream. An upstream session that was
/// established counts one effect; denials never establish one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    NoSideEffect,
    Established,
}

/// Redacted audit record (INV-013): approved database/role, upstream
/// endpoint, decision, reason and outcome. Never a password value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PgAudit {
    database: String,
    role: String,
    upstream: String,
    decision: Decision,
    reason: DenyClass,
    outcome: Outcome,
    detail: &'static str,
}

impl PgAudit {
    pub fn decision(&self) -> Decision {
        self.decision
    }

    pub fn reason(&self) -> DenyClass {
        self.reason
    }

    pub fn outcome(&self) -> Outcome {
        self.outcome
    }

    pub fn redacted_summary(&self) -> String {
        format!(
            "database={} role={} upstream={} decision={:?} reason={:?} detail={} outcome={:?}",
            self.database,
            self.role,
            self.upstream,
            self.decision,
            self.reason,
            self.detail,
            self.outcome,
        )
    }
}

/// The host-owned Postgres capability. Created only through `new`
/// (constructor-pinned, direct construction is impossible):
/// ```compile_fail
/// use sovereign::pgbridge::PgCapability;
/// fn no_override() {
///     let capability = PgCapability {
///         upstream_host: "db.internal".to_owned(),
///         database: "app".to_owned(),
///         role: "app-role".to_owned(),
///         lease_window: std::time::Duration::from_secs(60),
///     };
///     let _ = capability;
/// }
/// ```
#[derive(Clone, Debug)]
pub struct PgCapability {
    upstream_host: String,
    database: String,
    role: String,
    lease_window: Duration,
}

impl PgCapability {
    /// Host-owned approval: the upstream endpoint, the database and the
    /// role this capability relays, and the authorized session window.
    /// Host-held credentials (the password for `role`) live in the caller's
    /// host secret store — this module never accepts or emits them.
    pub fn new(
        upstream_endpoint: &Endpoint,
        database: &str,
        role: &str,
        lease_window: Duration,
    ) -> Result<Self, PgError> {
        for token in [database, role] {
            if token.is_empty()
                || token.len() > MAX_VALUE_BYTES
                || crate::authority::Workload::new(token).is_err()
            {
                return Err(PgError::InvalidCapability {
                    reason: "database/role must be validated tokens",
                });
            }
        }
        if lease_window.is_zero() || lease_window > Duration::from_secs(3600) {
            return Err(PgError::InvalidCapability {
                reason: "lease_window must be in 1s..=1h",
            });
        }
        Ok(Self {
            upstream_host: upstream_endpoint.host().to_owned(),
            database: database.to_owned(),
            role: role.to_owned(),
            lease_window,
        })
    }

    pub fn upstream_host(&self) -> &str {
        &self.upstream_host
    }

    pub fn database(&self) -> &str {
        &self.database
    }

    pub fn role(&self) -> &str {
        &self.role
    }

    /// Validate the guest's `StartupMessage` frame against the approval and
    /// produce the *upstream* startup frame the bridge sends. The lease is
    /// the #30/#32/#33-style authorization proof; the guest frame can only
    /// confirm, never retarget.
    ///
    /// Accepted gate steps: capability binding (lease digest), lease window,
    /// then strict frame grammar, then the exact-match parameter gate.
    pub fn authorize(
        &self,
        lease: &crate::connector::Lease,
        spec_digest: &str,
        guest_frame: &[u8],
    ) -> StartupOutcome {
        let deny = |error: PgError| {
            let audit = self.audit(Decision::Deny, Some(&error));
            StartupOutcome::Denied { audit, error }
        };

        // Capability binding first, then the session window (INV-005/012).
        if lease.capability() != spec_digest {
            return deny(PgError::CapabilityMismatch);
        }
        if lease.expired() {
            return deny(PgError::LeaseExpired);
        }

        let params = match parse_startup(guest_frame) {
            Ok(params) => params,
            Err(error) => return deny(error),
        };

        // Exact-match discipline: the guest confirms the approved role and
        // database — anything else (override value, extra parameter,
        // duplicate key) refuses.
        let mut role: Option<&str> = None;
        let mut database: Option<&str> = None;
        for (name, value) in &params {
            match name.as_str() {
                "user" => {
                    if role.is_some() {
                        return deny(PgError::ParamPolicy);
                    }
                    role = Some(value.as_str());
                }
                "database" => {
                    if database.is_some() {
                        return deny(PgError::ParamPolicy);
                    }
                    database = Some(value.as_str());
                }
                _ => return deny(PgError::ParamPolicy),
            }
        }
        if role != Some(self.role.as_str()) {
            return deny(PgError::RolePin);
        }
        if database != Some(self.database.as_str()) {
            return deny(PgError::DatabasePin);
        }

        // Building the upstream frame from the approval only.
        let upstream_frame = startup_frame(&[("user", &self.role), ("database", &self.database)]);
        let audit = self.audit(Decision::Allow, None);
        StartupOutcome::Authorized {
            upstream_frame,
            audit,
        }
    }

    fn audit(&self, decision: Decision, error: Option<&PgError>) -> PgAudit {
        let (reason, detail, outcome) = match error {
            None => (DenyClass::Permitted, "none", Outcome::Established),
            Some(error) => (error.denial_class(), error.detail(), Outcome::NoSideEffect),
        };
        PgAudit {
            database: self.database.clone(),
            role: self.role.clone(),
            upstream: self.upstream_host.clone(),
            decision,
            reason,
            outcome,
            detail,
        }
    }

    /// Classify the upstream's authentication request: SASL with the
    /// required mechanism only; plaintext password, MD5 and unknown
    /// mechanisms are a downgrade (never accepted), and any
    /// `ErrorResponse` denies. No fallback exists.
    pub fn classify_upstream(&self, frame: &[u8]) -> Result<UpstreamReply, PgError> {
        if frame.is_empty() || frame.len() > MAX_FRAME_BYTES {
            return Err(PgError::UpstreamUnavailable);
        }
        // Postgres messages start with a tag byte and u32 BE length.
        if frame.len() < 5 {
            return Err(PgError::UpstreamUnavailable);
        }
        let tag = frame[0];
        let len = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]) as usize;
        // The declared length must cover the actual bytes (length includes
        // itself, excludes the tag).
        if len < 4 || frame.len() - 1 < len {
            return Err(PgError::UpstreamUnavailable);
        }
        let body = &frame[1 + 4..1 + len];
        match tag {
            b'R' => {
                // Authentication message; code is the following u32 BE, and
                // a short authentication frame is an upstream fault, not a
                // panic (review F1).
                if body.len() < 4 {
                    return Err(PgError::UpstreamUnavailable);
                }
                let code = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                if code == AUTH_SASL_CODE as u32 {
                    // Mechanism list: zero-terminated C strings, scanned as
                    // whole items (no mid-token matches — review F2).
                    let mechanisms = &body[4..];
                    let offered = mechanisms
                        .split(|b| *b == 0)
                        .any(|item| item == REQUIRED_MECHANISM.as_bytes());
                    if offered {
                        Ok(UpstreamReply::SaslMechanismOffered)
                    } else {
                        Err(PgError::DowngradeRefused)
                    }
                } else {
                    // 3 = cleartext password, 5 = MD5, others unknown.
                    Err(PgError::DowngradeRefused)
                }
            }
            b'E' => Err(PgError::UpstreamDenied),
            _ => Err(PgError::UpstreamUnavailable),
        }
    }

    /// The guest-facing welcome bytes: built from non-secret approved facts
    /// only. No upstream credential, host password or token appears in any
    /// of these messages.
    pub fn guest_welcome_frame(&self) -> Vec<u8> {
        let ok = b"R\x00\x00\x00\x08\x00\x00\x00\x00".to_vec(); // AuthenticationOk
        let mut db = format!("Sdatabase\x00{}\x00", self.database).into_bytes();
        db[0] = b'S';
        let mut user = format!("Suser\x00{}\x00", self.role).into_bytes();
        user[0] = b'S';
        let ready = b"Z\x00\x00\x00\x05I".to_vec(); // ReadyForQuery (idle)
        let framed_db = frame_message(&db);
        let framed_user = frame_message(&user);
        let mut out =
            Vec::with_capacity(ok.len() + framed_db.len() + framed_user.len() + ready.len());
        out.extend_from_slice(&ok);
        out.extend_from_slice(&framed_db);
        out.extend_from_slice(&framed_user);
        out.extend_from_slice(&ready);
        out
    }

    /// One session establishment is up to one upstream effect. The
    /// `announce` format matches standard protocol size handling.
    pub fn upstream_bytes_sent_on(&self, upstream_frame: &[u8]) -> usize {
        upstream_frame.len()
    }

    /// Audit-summary text for operators (the same redacted shape the
    /// gate's audits carry — approved facts only).
    pub fn audit_summary_text(&self) -> String {
        PgAudit {
            database: self.database.clone(),
            role: self.role.clone(),
            upstream: self.upstream_host.clone(),
            decision: Decision::Allow,
            reason: DenyClass::Permitted,
            outcome: Outcome::NoSideEffect,
            detail: "none",
        }
        .redacted_summary()
    }

    /// The authorized session window.
    pub fn lease_window(&self) -> Duration {
        self.lease_window
    }
}

/// Result of the startup gate.
#[derive(Debug)]
pub enum StartupOutcome {
    Authorized {
        upstream_frame: Vec<u8>,
        audit: PgAudit,
    },
    Denied {
        audit: PgAudit,
        error: PgError,
    },
}

/// The upstream's possible replies this version relays.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpstreamReply {
    SaslMechanismOffered,
}

/// Parse a guest `StartupMessage`: strict, bounded, protocol-checked.
/// `SSLRequest` and other special codes refuse; versions other than 3.0
/// refuse; parameter pairs are bounded.
fn parse_startup(frame: &[u8]) -> Result<Vec<(String, String)>, PgError> {
    if frame.len() < 8 || frame.len() > MAX_FRAME_BYTES {
        return Err(PgError::InvalidFrame);
    }
    let len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
    if len < 8 || len as usize != frame.len() {
        return Err(PgError::InvalidFrame);
    }
    let version = u32::from_be_bytes([frame[4], frame[5], frame[6], frame[7]]);
    if version == SSL_REQUEST_CODE {
        return Err(PgError::ProtocolRefused {
            detail: "ssl-request",
        });
    }
    if version != PROTOCOL_VERSION {
        return Err(PgError::ProtocolRefused {
            detail: "unsupported-version",
        });
    }
    // Parameters: zero-terminated "name\0value\0" pairs, final byte 0.
    let body = &frame[8..];
    if body.is_empty() || body[body.len() - 1] != 0 {
        return Err(PgError::InvalidFrame);
    }
    let mut params = Vec::new();
    let mut field = Vec::new();
    let mut expecting_name = true;
    let mut name = String::new();
    let mut count = 0usize;
    for b in &body[..body.len() - 1] {
        let byte = *b;
        if byte == 0 {
            if expecting_name {
                if field.is_empty() || field.len() > MAX_VALUE_BYTES {
                    return Err(PgError::InvalidFrame);
                }
                name = String::from_utf8_lossy(&field).to_string();
                expecting_name = false;
            } else {
                if field.len() > MAX_VALUE_BYTES {
                    return Err(PgError::InvalidFrame);
                }
                params.push((name.clone(), String::from_utf8_lossy(&field).to_string()));
                expecting_name = true;
                field.clear();
                count += 1;
                if count > MAX_PARAMS {
                    return Err(PgError::ParamPolicy);
                }
                continue;
            }
            field.clear();
            continue;
        }
        // Printable ASCII only (sans NUL); control bytes refuse.
        if !byte.is_ascii_graphic() {
            return Err(PgError::InvalidFrame);
        }
        field.push(byte);
    }
    if !expecting_name {
        return Err(PgError::InvalidFrame);
    }
    Ok(params)
}

/// Frame a backend-style message ("S"-tagged parameter status etc.) into
/// the length-prefixed wire format (`Int32` includes itself and the
/// payload, excludes the tag byte).
fn frame_message(body: &[u8]) -> Vec<u8> {
    let len = (body.len() + 3) as u32;
    let mut out = Vec::with_capacity(body.len() + 5);
    out.push(body[0]);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body[1..]);
    out
}

/// Build a startup frame from approved parameters.
fn startup_frame(params: &[(&str, &str)]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
    for (name, value) in params {
        body.extend_from_slice(name.as_bytes());
        body.push(0);
        body.extend_from_slice(value.as_bytes());
        body.push(0);
    }
    body.push(0);
    let len = (body.len() + 4) as u32;
    let mut out = Vec::with_capacity(body.len() + 4);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    out
}
