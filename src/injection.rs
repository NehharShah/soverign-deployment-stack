#![forbid(unsafe_code)]
//! Explicit per-capability credential injection (INV-001/003/005/010/012/013/014).
//!
//! The seam between credential custody (#28/#29) and the dispatch gate (#26):
//! turn an **admitted** attempt — proven by an authorization [`Lease`], a
//! constructor-private type the harness cannot forge — plus host-held
//! credential bytes into an immutable [`OutboundRequest`] that carries the
//! credential in **exactly one** approved location: one Authorization header
//! value of the approved endpoint, method, target and resource of one
//! [`ConnectorSpec`]. Generic placeholder replacement is deliberately
//! impossible to express: there is no query, body or multi-header injection
//! API at all.
//!
//! Refused here, by construction:
//!
//! - **Injection without authorization** — `inject` requires a real `Lease`
//!   from `RestrictedConnector::admit`; the `Lease` type has private fields
//!   and no constructor (pinned by a compile-fail doctest). An expired lease
//!   is refused at injection time (INV-005).
//! - **Caller Authorization override** — any pre-existing Authorization
//!   header in the attempt, however spelled by case, duplicates or values,
//!   denies with [`InjectionError::CallerAuthorizationOverride`]. Admission
//!   independently rejects Authorization as an unsupported guest header, so
//!   the override cannot reach this gate through the normal path either.
//! - **Query/body sentinel placement** — the target must equal the spec's
//!   literal path (anything carrying a query part is a mismatch before the
//!   header value is even built); the credential is emitted only as a header
//!   value; and any reflection of the credential bytes into the target or a
//!   carried header value denies
//!   ([`InjectionError::CredentialReflectedInTarget`]). `OutboundRequest` is
//!   immutable with private fields and has no body field — a credential
//!   cannot be steered into a body or a query.
//! - **Duplicate headers** — carried header names must remain unique and in
//!   the `#26`-legal set; the credential header is appended exactly once and
//!   the result is immutable.
//! - **Alternate host / endpoint drift** — host and SNI must match the
//!   approved endpoint (case-insensitive DNS rule, identical to `#26`);
//!   method, target and resource must match the plan. Plaintext is refused
//!   outright (`Scheme::Tls` only).
//!
//! Audit scope (INV-013/INV-014): this module performs no I/O, so a denial
//! here records `NoSideEffect` for *the credential bind step* — the sibling
//! connector admission may already hold one admitted in-flight effect; this
//! audit never claims otherwise. Also not combined here with the #048
//! effect-budget semantics: one admitted, non-expired lease can be injected
//! more than once by its holder; enforcement of a single dispatch (and any
//! single-use lease) belongs to the transport/effect-budget layer — this
//! residual is recorded in `docs/evidence/030.md` (INV-014).
//!
//! What is deliberately **not** done here: TLS establishment and the raw
//! byte framing of the final request are transport concerns. The credential
//! bytes reach the caller's trusted dispatch layer through
//! [`OutboundRequest::headers`], which is host-side API; the lease-binding
//! between lease and spec instance (an admitted lease cannot be verified to
//! originate from this plan's exact spec instance) is #048-wiring territory
//! and documented as a residual in the evidence doc. Honest status:
//! DECLARED design with VERIFIED injection-gate semantics at the fixture
//! level; actual transport remains UNKNOWN (INV-014).
//!
//! The authorization proof is structurally unforgeable:
//! ```compile_fail
//! use sovereign::connector::Lease;
//! let lease = Lease {
//!     deadline: std::time::Instant::now(),
//! };
//! ```
//!
//! Audits are redacted (INV-013): service, endpoint, approved header,
//! decision, reason and outcome — never credential bytes, never the
//! credential reference value, never guest payloads.

use crate::authority::Resource;
use crate::connector::{ConnectorSpec, Lease, Scheme};
use crate::connector::{valid_header_name, valid_header_value};
use std::collections::HashSet;

const MAX_CREDENTIAL_BYTES: usize = 4096;
/// The single approved injection header, matched case-insensitively against
/// attempt headers and emitted exactly once, canonically spelled in the
/// produced request.
pub const APPROVED_HEADER: &str = "authorization";

/// A fail-closed refusal class. Every refusal names its class (INV-013).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InjectionError {
    InvalidPlan { reason: &'static str },
    LeaseExpired,
    CapabilityMismatch,
    PlaintextRefused,
    MethodDrift,
    TargetDrift,
    AlternateEndpoint,
    ResourceDrift,
    CallerAuthorizationOverride,
    HeaderRejected,
    CredentialReflectedInTarget,
    EmptyCredential,
    OversizedCredential,
    MalformedCredential,
}

impl InjectionError {
    /// The refusal class named in the audit — mirrors [`InjectionError`].
    pub fn denial_class(&self) -> DenyClass {
        match self {
            Self::InvalidPlan { .. } => DenyClass::InvalidPlan,
            Self::LeaseExpired => DenyClass::LeaseExpired,
            Self::CapabilityMismatch => DenyClass::CapabilityMismatch,
            Self::PlaintextRefused => DenyClass::PlaintextRefused,
            Self::MethodDrift => DenyClass::MethodDrift,
            Self::TargetDrift => DenyClass::TargetDrift,
            Self::AlternateEndpoint => DenyClass::AlternateEndpoint,
            Self::ResourceDrift => DenyClass::ResourceDrift,
            Self::CallerAuthorizationOverride => DenyClass::CallerAuthorizationOverride,
            Self::HeaderRejected => DenyClass::HeaderRejected,
            Self::CredentialReflectedInTarget => DenyClass::CredentialReflectedInTarget,
            Self::EmptyCredential => DenyClass::EmptyCredential,
            Self::OversizedCredential => DenyClass::OversizedCredential,
            Self::MalformedCredential => DenyClass::MalformedCredential,
        }
    }
}

impl std::fmt::Display for InjectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPlan { reason } => write!(f, "invalid injection plan: {reason}"),
            Self::LeaseExpired => {
                write!(f, "the authorization lease has expired")
            }
            Self::CapabilityMismatch => {
                write!(f, "the lease was admitted for a different capability")
            }
            Self::PlaintextRefused => {
                write!(f, "plaintext is never approved for credential injection")
            }
            Self::MethodDrift => {
                write!(f, "the attempt method drifts from the approved capability")
            }
            Self::TargetDrift => {
                write!(
                    f,
                    "the attempt target drifts from the approved literal path"
                )
            }
            Self::AlternateEndpoint => {
                write!(
                    f,
                    "the attempt names an endpoint other than the approved one"
                )
            }
            Self::ResourceDrift => {
                write!(f, "the attempt resource drifts from the approved resource")
            }
            Self::CallerAuthorizationOverride => {
                write!(f, "the attempt already carries an authorization position")
            }
            Self::HeaderRejected => {
                write!(f, "a carried header is not admitted with a credential")
            }
            Self::CredentialReflectedInTarget => {
                write!(
                    f,
                    "the credential material would be reflected outside the approved header"
                )
            }
            Self::EmptyCredential => write!(f, "the broker credential is empty"),
            Self::OversizedCredential => {
                write!(f, "the broker credential exceeds the approved size")
            }
            Self::MalformedCredential => {
                write!(f, "the broker credential is not a valid token value")
            }
        }
    }
}

impl std::error::Error for InjectionError {}

/// Audit reason class — mirrors [`InjectionError`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DenyClass {
    Permitted,
    InvalidPlan,
    LeaseExpired,
    CapabilityMismatch,
    PlaintextRefused,
    MethodDrift,
    TargetDrift,
    AlternateEndpoint,
    ResourceDrift,
    CallerAuthorizationOverride,
    HeaderRejected,
    CredentialReflectedInTarget,
    EmptyCredential,
    OversizedCredential,
    MalformedCredential,
}

/// Allow/deny for the audit trail.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Allow,
    Deny,
}

/// Whether an injectable request existed. A denial never produces one —
/// there is no "partial" request carrying partial credential state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// Denied: no injectable request existed, no side effect.
    NoSideEffect,
    /// The credential was bound into the single approved header; the caller
    /// owes exactly one dispatch of the returned request.
    Injected,
}

/// Redacted audit record. No credential bytes, no credential reference, no
/// guest payload material (INV-013).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InjectionAudit {
    service: String,
    endpoint: String,
    approved_header: &'static str,
    decision: Decision,
    reason: DenyClass,
    outcome: Outcome,
}

impl InjectionAudit {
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
    /// credential reference or any guest payload.
    pub fn redacted_summary(&self) -> String {
        format!(
            "service={} endpoint={} approved_header={} decision={:?} reason={:?} outcome={:?}",
            self.service,
            self.endpoint,
            self.approved_header,
            self.decision,
            self.reason,
            self.outcome,
        )
    }
}

/// The immutable, dispatch-ready request carrying the credential in exactly
/// one approved header. Constructible only through [`InjectionPlan::inject`]
/// on an admitted attempt; direct construction is impossible:
/// ```compile_fail
/// use sovereign::injection::OutboundRequest;
/// fn no_forge() {
///     let request = OutboundRequest {
///         method: "GET".to_owned(),
///         target: "/v1/payments".to_owned(),
///         host: "api.example.com".to_owned(),
///         headers: vec![("authorization".to_owned(), "Bearer x".to_owned())],
///     };
///     let _ = request;
/// }
/// ```
///
/// No `Clone`: duplicating a credentialed request is a transport decision,
/// not something this module hands out silently.
pub struct OutboundRequest {
    /// Always TLS: plaintext is refused at injection.
    scheme: Scheme,
    /// The approved endpoint port the transport must dial.
    port: u16,
    method: String,
    target: String,
    host: String,
    /// The carried headers *including* the credential header. Host-side
    /// dispatch API; never logged.
    headers: Vec<(String, String)>,
}

impl OutboundRequest {
    /// Always [`Scheme::Tls`]: a plaintext dispatch-ready request cannot be
    /// produced by this module.
    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    /// The approved endpoint port; a dispatch layer must dial this, not a
    /// default.
    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn method(&self) -> &str {
        &self.method
    }

    pub fn target(&self) -> &str {
        &self.target
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    /// The carried headers, including the single credential header. The
    /// credential bytes exist here only; this accessor is the trusted
    /// dispatch layer's read-once view — never logged, never forwarded to
    /// the guest.
    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }

    /// The total number of carried headers — the approved one included
    /// exactly once, by construction.
    pub fn header_count(&self) -> usize {
        self.headers.len()
    }
}

impl std::fmt::Debug for OutboundRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redact every header value: a debug log must never carry the
        // credential even if a future header set ever includes more.
        let headers = self
            .headers
            .iter()
            .map(|(name, _)| (name.as_str(), "<redacted>"))
            .collect::<Vec<_>>();
        f.debug_struct("OutboundRequest")
            .field("method", &self.method)
            .field("target", &self.target)
            .field("host", &self.host)
            .field("headers", &headers)
            .finish()
    }
}

/// The result of injection.
#[derive(Debug)]
pub enum InjectionOutcome {
    Injected {
        request: OutboundRequest,
        audit: InjectionAudit,
    },
    Denied {
        audit: InjectionAudit,
        error: InjectionError,
    },
}

/// The per-capability injection plan: derived from the approved
/// [`ConnectorSpec`] plus a host-owned auth scheme token. There is no public
/// field or setter that could retarget the location; the plan pins endpoint,
/// method, target, resource and spec digest so `inject` can re-derive the
/// approved capability independently of the spec instance's lifetime.
#[derive(Clone, Debug)]
pub struct InjectionPlan {
    spec_digest: String,
    service: String,
    host: String,
    port: u16,
    method: &'static str,
    target: String,
    resource: Resource,
    auth_scheme: String,
}

impl InjectionPlan {
    /// The host derives the plan from the approved spec; the auth scheme is
    /// the host-owned token forming the header value `<scheme> <credential>`
    /// (for example `Bearer`).
    pub fn new(spec: &ConnectorSpec, auth_scheme: impl AsRef<str>) -> Result<Self, InjectionError> {
        let auth_scheme = auth_scheme.as_ref().to_owned();
        if auth_scheme.is_empty() || auth_scheme.len() > 32 {
            return Err(InjectionError::InvalidPlan {
                reason: "auth scheme must be a 1..=32 byte token",
            });
        }
        if crate::authority::Workload::new(auth_scheme.as_str()).is_err() {
            return Err(InjectionError::InvalidPlan {
                reason: "auth scheme must be a validated token",
            });
        }
        Ok(Self {
            spec_digest: spec.digest(),
            service: spec.service().as_str().to_owned(),
            host: spec.endpoint().host().to_owned(),
            port: spec.endpoint().port(),
            method: spec.method().as_str(),
            target: spec.path().to_owned(),
            resource: spec.resource().clone(),
            auth_scheme,
        })
    }

    /// The spec digest this plan was derived from; `inject` compares it
    /// byte-for-byte against the admitted lease's bind.
    pub fn spec_digest(&self) -> &str {
        &self.spec_digest
    }

    pub fn auth_scheme(&self) -> &str {
        &self.auth_scheme
    }

    /// The approved endpoint port.
    pub fn approved_port(&self) -> u16 {
        self.port
    }

    /// The only header the credential can ever reach.
    pub fn approved_header(&self) -> &'static str {
        APPROVED_HEADER
    }

    /// Bind the broker credential into the single approved header of an
    /// **admitted** attempt. The lease is the authorization proof (its
    /// expiry is re-checked here); the attempt is fully re-validated against
    /// the plan so a lease cannot be laundered into a different request
    /// shape. On denial, no request is produced.
    pub fn inject(
        &self,
        lease: &Lease,
        attempt: &crate::connector::HttpAttempt,
        credential: &[u8],
    ) -> InjectionOutcome {
        let deny = |error: InjectionError| InjectionOutcome::Denied {
            audit: self.audit(Decision::Deny, error.denial_class()),
            error,
        };

        // The lease must have been minted for exactly this plan's approved
        // capability: a lease admitted for another spec — however
        // legitimate — is not an authorization for this credential append
        // (INV-005). The digest comparison is byte-for-byte; an attempted
        // cross-capability lease is refused before any other consideration.
        if lease.capability() != self.spec_digest {
            return deny(InjectionError::CapabilityMismatch);
        }
        // The lease is authorization only until its deadline (INV-005).
        // Note the boundary is inclusive here (deny at now >= deadline) while
        // connector completion uses a strict-greater timeout check — both
        // directions are fail-closed/safe for their own decision.
        if lease.expired() {
            return deny(InjectionError::LeaseExpired);
        }

        // Credential shape first: nothing of the attempt is trusted onto an
        // invalid value.
        if credential.is_empty() {
            return deny(InjectionError::EmptyCredential);
        }
        if credential.len() > MAX_CREDENTIAL_BYTES {
            return deny(InjectionError::OversizedCredential);
        }
        // A token: printable ASCII without spaces ([#26 header-value grammar
        // forbids space in a value; the scheme/value separator is ours]).
        if !credential
            .iter()
            .all(|b| b.is_ascii_graphic() && *b != b' ')
        {
            return deny(InjectionError::MalformedCredential);
        }

        // Plaintext never carries a credential.
        if attempt.scheme() != Scheme::Tls {
            return deny(InjectionError::PlaintextRefused);
        }

        // Attempt drift: the approved capability exactly, or nothing.
        if attempt.method() != self.method {
            return deny(InjectionError::MethodDrift);
        }
        if attempt.target() != self.target {
            return deny(InjectionError::TargetDrift);
        }
        if !attempt.host().eq_ignore_ascii_case(&self.host)
            || !attempt.sni().eq_ignore_ascii_case(&self.host)
        {
            return deny(InjectionError::AlternateEndpoint);
        }
        if attempt.resource() != &self.resource {
            return deny(InjectionError::ResourceDrift);
        }

        // Caller Authorization override: any pre-existing approved-name
        // header denies before anything is appended (duplicates included).
        // Carried headers must otherwise stay in the #26-legal set: unique,
        // legal names, legal values.
        let mut carried: Vec<(String, String)> = Vec::with_capacity(attempt.headers().len() + 1);
        let mut seen = HashSet::new();
        for (name, value) in attempt.headers() {
            let key = name.to_ascii_lowercase();
            if key == APPROVED_HEADER {
                return deny(InjectionError::CallerAuthorizationOverride);
            }
            if !seen.insert(key.clone()) {
                return deny(InjectionError::HeaderRejected);
            }
            if !valid_header_name(name)
                || !valid_header_value(value)
                || !matches!(key.as_str(), "accept" | "content-type")
            {
                return deny(InjectionError::HeaderRejected);
            }
            carried.push((name.clone(), value.clone()));
        }

        // Credential reflection outside the approved location: the target
        // and every carried value are checked; the credential must appear
        // exactly once — in the header appended below.
        let credential_text = String::from_utf8_lossy(credential).to_ascii_lowercase();
        if attempt
            .target()
            .to_ascii_lowercase()
            .contains(&credential_text)
            || carried
                .iter()
                .any(|(_, value)| value.to_ascii_lowercase().contains(&credential_text))
        {
            return deny(InjectionError::CredentialReflectedInTarget);
        }

        // Exactly one append, canonically spelled; the result is immutable.
        // The joined value `<scheme> <token>` is valid HTTP because both
        // parts were individually validated as space-free tokens above and
        // the single separator space is this module's own constant (the #26
        // value grammar stays the rule for guest-carried values only).
        let value = format!(
            "{} {}",
            self.auth_scheme,
            String::from_utf8_lossy(credential)
        );
        carried.push((APPROVED_HEADER.to_owned(), value));

        let audit = self.audit(Decision::Allow, DenyClass::Permitted);
        InjectionOutcome::Injected {
            request: OutboundRequest {
                scheme: attempt.scheme(),
                port: self.port,
                method: self.method.to_owned(),
                target: self.target.clone(),
                host: self.host.clone(),
                headers: carried,
            },
            audit,
        }
    }

    fn audit(&self, decision: Decision, reason: DenyClass) -> InjectionAudit {
        let outcome = if decision == Decision::Allow {
            Outcome::Injected
        } else {
            Outcome::NoSideEffect
        };
        InjectionAudit {
            service: self.service.clone(),
            endpoint: format!("{}:{}", self.host, self.port),
            approved_header: APPROVED_HEADER,
            decision,
            reason,
            outcome,
        }
    }
}
