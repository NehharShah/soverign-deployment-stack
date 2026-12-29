#![forbid(unsafe_code)]
//! Restricted HTTP capability connector.
//!
//! A host-owned, fail-closed admission gate for one exact external operation:
//! exact TLS endpoint (DNS name + port), one exact method, one exact literal
//! path, one exact semantic resource, and explicit bounds on request bytes,
//! response bytes, timeout and concurrency. The guest declares an attempt; the
//! host constructs the final request from the approved spec. The guest never
//! supplies the final request and never sees a credential.
//!
//! Refused here, by construction:
//!
//! - redirect escape (3xx responses, Location headers, redirect-following),
//! - CONNECT tunnels and any non-exact method,
//! - host/SNI disagreement,
//! - duplicate or unsupported headers (guest-declared and response-declared),
//! - plaintext schemes, absolute-form targets, dot segments and percent-
//!   encoding (malformed target shapes),
//! - response smuggling patterns (trailing bytes, missing/mismatched
//!   content-length, transfer-encoding, upgrade, connection, unknown headers).
//!
//! What is deliberately **not** done here: TLS verification, byte-level HTTP
//! parsing of the request, retries, credential injection at dispatch and any
//! live dial — those belong to the transport layer, which wires to this gate.
//! This module validates semantic shape; it does not establish that the dial
//! succeeded or that an upstream actually honored the contract. Honest status:
//! DECLARED design with VERIFIED admission semantics; actual transport remains
//! UNKNOWN (INV-014).
//!
//! Audit records are redacted (INV-013): they name the service, endpoint,
//! method, path, resource, spec digest, decision, reason, outcome and the fixed
//! host-side injection location — never credential bytes, never the credential
//! reference, never guest payloads.

use crate::authority::{Resource, Workload};
use httparse::Status;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::time::{Duration, Instant};

const MAX_HOSTNAME_BYTES: usize = 253;
const MAX_LABEL_BYTES: usize = 63;
const MAX_PATH_BYTES: usize = 512;
const MAX_HEADER_NAME_BYTES: usize = 64;
const MAX_HEADER_VALUE_BYTES: usize = 256;
const MAX_HEADERS: usize = 8;
const MAX_METHOD_BYTES: usize = 32;
const MAX_CREDENTIAL_BYTES: usize = 128;

/// Fixed injection location. There is exactly one: host-side, at dispatch,
/// for the approved endpoint only. Any other location is not an accepted
/// semantics of this connector.
pub const INJECTION_LOCATION: &str = "host-side, at dispatch, for the approved endpoint only";

const RESPONSE_CONTENT_TYPES: &[&str] =
    &["application/json", "application/octet-stream", "text/plain"];

/// The TLS schemes this connector accepts. Any other representation is an
/// unsupported semantic, rejected at admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scheme {
    Tls,
    /// Plaintext is never admitted: a plaintext endpoint is not an approved
    /// TLS operation and is not reachable through this connector.
    Plaintext,
}

/// An outbound HTTP method the exact-match spec may declare. `CONNECT` is
/// deliberately absent: tunnels are never admitted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
    Head,
}

impl std::str::FromStr for HttpMethod {
    type Err = ();

    /// Parse the exact, case-sensitive method token (HTTP methods are
    /// case-sensitive). Refusal is `Err(())` for anything outside the allowlist.
    fn from_str(method: &str) -> Result<Self, Self::Err> {
        Ok(match method {
            "GET" => Self::Get,
            "POST" => Self::Post,
            "PUT" => Self::Put,
            "PATCH" => Self::Patch,
            "DELETE" => Self::Delete,
            "HEAD" => Self::Head,
            _ => return Err(()),
        })
    }
}

impl HttpMethod {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Head => "HEAD",
        }
    }
}

/// A validated DNS hostname. Never an IP literal, never `localhost`, never a
/// trailing-dot spelling, never a purely numeric label — a DNS name is never
/// "127.0.0.1"-shaped (DNS-rebinding posture).
fn is_valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > MAX_HOSTNAME_BYTES {
        return false;
    }
    // Reject any IP literal (v4/v6) outright.
    if host.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    if host == "localhost" || host == "localhost.localdomain" {
        return false;
    }
    if host.ends_with('.') || host.contains("..") {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > MAX_LABEL_BYTES {
            return false;
        }
        let first = label.as_bytes()[0];
        let last = label.as_bytes()[label.len() - 1];
        if !first.is_ascii_alphanumeric() || !last.is_ascii_alphanumeric() {
            return false;
        }
        for &b in label.as_bytes() {
            if !b.is_ascii_alphanumeric() && b != b'-' {
                return false;
            }
        }
        if label.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
    }
    true
}

/// An exact TLS endpoint: a validated DNS hostname and a port. A plaintext
/// endpoint is not representable; TLS is always required and is never
/// negotiable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Endpoint {
    host: String,
    port: u16,
}

impl Endpoint {
    pub fn new(host: impl AsRef<str>, port: u16) -> Result<Self, ConnectorError> {
        let host = host.as_ref().trim_end().to_ascii_lowercase();
        // Deliberately reject trailing dot; host names are never compared
        // against a trailing-dot spelling.
        if host.ends_with('.') {
            return Err(ConnectorError::InvalidSpec {
                reason: "hostname must not carry a trailing dot",
            });
        }
        if !is_valid_hostname(&host) {
            return Err(ConnectorError::InvalidSpec {
                reason: "endpoint host must be a validated DNS name",
            });
        }
        if port == 0 {
            return Err(ConnectorError::InvalidSpec {
                reason: "endpoint port must be in 1..=65535",
            });
        }
        Ok(Self { host, port })
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }
}

/// An opaque credential reference. This records **where** the credential is
/// injected (host-side, at dispatch, for the approved endpoint only) — it is
/// never the secret itself, never leaked into audit output or logs, and never
/// usable as an injection location by anything else (INV-003).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CredentialRef {
    id: String,
}

impl CredentialRef {
    pub fn new(id: impl AsRef<str>) -> Result<Self, ConnectorError> {
        let id = id.as_ref();
        let bytes = id.as_bytes();
        if bytes.is_empty()
            || bytes.len() > MAX_CREDENTIAL_BYTES
            || bytes
                .iter()
                .any(|b| !b.is_ascii_alphanumeric() && !matches!(b, b'.' | b'_' | b'-' | b':'))
        {
            return Err(ConnectorError::InvalidSpec {
                reason: "credential reference must be an opaque printable id",
            });
        }
        Ok(Self { id: id.to_owned() })
    }

    /// Opaque id, used by the host dispatch layer — never logged, never audited.
    pub fn as_str(&self) -> &str {
        &self.id
    }
}

/// Literal path shape: must be a byte-exact, non-encoded, non-segment-
/// traversal path starting with `/`. Dot segments, double slashes, trailing
/// slashes, query strings, fragments, percent-encoding, control bytes and
/// absolute-form references are all refused.
/// Structural shape shared by construction and admission — one rule, one place
/// (a guest-declared attempt can never drift between the two paths).
fn attempt_shape_error(
    method: &str,
    target: &str,
    host: &str,
    sni: &str,
    header_count: usize,
) -> Option<ConnectorError> {
    if method.is_empty()
        || method.len() > MAX_METHOD_BYTES
        || target.is_empty()
        || target.len() > MAX_PATH_BYTES
        || host.is_empty()
        || host.len() > MAX_HOSTNAME_BYTES
        || sni.is_empty()
        || sni.len() > MAX_HOSTNAME_BYTES
        || header_count > MAX_HEADERS
    {
        return Some(ConnectorError::InvalidAttempt);
    }
    None
}

fn is_valid_path(path: &str) -> bool {
    if path.is_empty() || path.len() > MAX_PATH_BYTES {
        return false;
    }
    if !path.starts_with('/') {
        return false;
    }
    for b in path.as_bytes() {
        if !matches!(
            b,
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-' | b'~' | b'/'
        ) {
            return false;
        }
    }
    if path == "/" {
        return true;
    }
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    // Any trailing slash, or any empty-segment pattern (`//`), is invalid:
    // the path ends with `/` or contains `//` if we see one.
    if path.ends_with('/') || path.contains("//") {
        return false;
    }
    for segment in segments {
        if segment == "." || segment == ".." {
            return false;
        }
    }
    true
}

/// The approved, host-owned specification for one exact HTTP operation.
#[derive(Clone, Debug)]
pub struct ConnectorSpec {
    service: Workload,
    endpoint: Endpoint,
    method: HttpMethod,
    path: String,
    resource: Resource,
    expected_status: u16,
    max_request_bytes: u64,
    max_response_bytes: u64,
    timeout: Duration,
    max_concurrency: u32,
    credential: CredentialRef,
}

impl ConnectorSpec {
    /// Reject anything that would let the guest widen the endpoint, method,
    /// path or resource, or smuggle an unsupported semantic.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        service: &str,
        endpoint: Endpoint,
        method: HttpMethod,
        path: &str,
        resource: Resource,
        expected_status: u16,
        max_request_bytes: u64,
        max_response_bytes: u64,
        timeout: Duration,
        max_concurrency: u32,
        credential: CredentialRef,
    ) -> Result<Self, ConnectorError> {
        let service = Workload::new(service).map_err(|_| ConnectorError::InvalidSpec {
            reason: "service must be a validated workload name",
        })?;
        if !is_valid_path(path) {
            return Err(ConnectorError::InvalidSpec {
                reason: "path must be an exact, non-encoded, non-traversing literal",
            });
        }
        if !(200..=599).contains(&expected_status) {
            return Err(ConnectorError::InvalidSpec {
                reason: "expected_status must be a final (200..=599) status",
            });
        }
        if (300..=399).contains(&expected_status) {
            return Err(ConnectorError::InvalidSpec {
                reason: "expected_status must not be a redirect status",
            });
        }
        if max_request_bytes == 0 {
            return Err(ConnectorError::InvalidSpec {
                reason: "max_request_bytes must be positive",
            });
        }
        if max_response_bytes == 0 {
            return Err(ConnectorError::InvalidSpec {
                reason: "max_response_bytes must be positive",
            });
        }
        if timeout < Duration::from_millis(1) {
            return Err(ConnectorError::InvalidSpec {
                reason: "timeout must be at least 1ms",
            });
        }
        if max_concurrency == 0 {
            return Err(ConnectorError::InvalidSpec {
                reason: "max_concurrency must be positive",
            });
        }
        Ok(Self {
            service,
            endpoint,
            method,
            path: path.to_owned(),
            resource,
            expected_status,
            max_request_bytes,
            max_response_bytes,
            timeout,
            max_concurrency,
            credential,
        })
    }

    /// Canonical digest binding the whole spec, including a hash of the
    /// credential reference. The digest never contains credential bytes.
    pub fn digest(&self) -> String {
        let credential_hash = hex_digest(self.credential.as_str().as_bytes());
        let canonical = format!(
            "sovereign-connector-v1|service={}|host={}|port={}|method={}|path={}|status={}|req_max={}|resp_max={}|timeout_ms={}|max_concurrency={}|resource={}/{}/{}|credential_hash={}",
            self.service.as_str(),
            self.endpoint.host,
            self.endpoint.port,
            self.method.as_str(),
            self.path,
            self.expected_status,
            self.max_request_bytes,
            self.max_response_bytes,
            self.timeout.as_millis(),
            self.max_concurrency,
            self.resource.namespace(),
            self.resource.owner(),
            self.resource.name(),
            credential_hash,
        );
        hex_digest(canonical.as_bytes())
    }

    pub fn service(&self) -> &Workload {
        &self.service
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    pub fn method(&self) -> HttpMethod {
        self.method
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn resource(&self) -> &Resource {
        &self.resource
    }

    pub fn expected_status(&self) -> u16 {
        self.expected_status
    }

    pub fn max_request_bytes(&self) -> u64 {
        self.max_request_bytes
    }

    pub fn max_response_bytes(&self) -> u64 {
        self.max_response_bytes
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub fn max_concurrency(&self) -> u32 {
        self.max_concurrency
    }

    /// Opaque credential reference, used by the dispatch layer — never logged.
    pub fn credential(&self) -> &CredentialRef {
        &self.credential
    }
}

fn hex_digest(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Guest-declared attempt. The guest never supplies the final request; the
/// host validates the declaration against the approved spec and constructs
/// the request itself.
#[derive(Clone, Debug)]
pub struct HttpAttempt {
    method: String,
    target: String,
    scheme: Scheme,
    host: String,
    sni: String,
    resource: Resource,
    request_bytes: Option<u64>,
    headers: Vec<(String, String)>,
}

impl HttpAttempt {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        method: impl AsRef<str>,
        target: impl AsRef<str>,
        scheme: Scheme,
        host: impl AsRef<str>,
        sni: impl AsRef<str>,
        resource: Resource,
        request_bytes: Option<u64>,
        headers: Vec<(String, String)>,
    ) -> Result<Self, ConnectorError> {
        let method = method.as_ref().to_owned();
        let target = target.as_ref().to_owned();
        let host = host.as_ref().to_owned();
        let sni = sni.as_ref().to_owned();
        if let Some(error) = attempt_shape_error(&method, &target, &host, &sni, headers.len()) {
            return Err(error);
        }
        Ok(Self {
            method,
            target,
            scheme,
            host,
            sni,
            resource,
            request_bytes,
            headers,
        })
    }

    pub fn method(&self) -> &str {
        &self.method
    }

    pub fn target(&self) -> &str {
        &self.target
    }

    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn sni(&self) -> &str {
        &self.sni
    }

    pub fn resource(&self) -> &Resource {
        &self.resource
    }

    pub fn request_bytes(&self) -> Option<u64> {
        self.request_bytes
    }

    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }
}

/// Lease for one admitted attempt. Consumed by `complete` (or leaked, pinning
/// the in-flight slot — fail closed). The harness cannot reuse it twice:
/// completion takes ownership. The lease binds the admitted capability's
/// spec digest so downstream consumers (credential injection) can verify
/// the authorization actually belongs to their approved capability.
#[derive(Debug)]
pub struct Lease {
    deadline: Instant,
    /// The spec digest of the capability this lease admits; opaque to
    /// holders, compared byte-for-byte by the injection gate.
    capability: String,
}

impl Lease {
    /// Whether the admitted authorization window has passed. Downstream
    /// consumers of a granted lease (credential injection) fail closed on an
    /// expired lease rather than extending the authority.
    pub fn expired(&self) -> bool {
        Instant::now() >= self.deadline
    }

    /// The spec digest of the admitted capability. Host-side only; compared
    /// (never logged) by downstream authorization consumers.
    pub fn capability(&self) -> &str {
        &self.capability
    }
}

/// Dispatch outcome after the attempt has been validated and queued for send.
#[derive(Debug)]
pub enum AdmitOutcome {
    Admitted {
        lease: Lease,
        audit: ConnectorAudit,
    },
    Denied {
        audit: ConnectorAudit,
        error: ConnectorError,
    },
}

/// Completion outcome after the hostile upstream exchange is consumed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CompletionOutcome {
    Completed {
        audit: ConnectorAudit,
    },
    Rejected {
        audit: ConnectorAudit,
        error: ConnectorError,
    },
    TimedOut {
        audit: ConnectorAudit,
    },
}

/// Failure class named in the audit (INV-013). Allowed dispatches are Permitted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DenyClass {
    Permitted,
    InvalidAttempt,
    InvalidSpec,
    UnsupportedScheme,
    ConnectTunnelRejected,
    AbsoluteFormTarget,
    InvalidTarget,
    PathMismatch,
    MethodMismatch,
    HostMismatch,
    SniMismatch,
    ResourceMismatch,
    BodyTooLarge,
    DuplicateHeaders,
    UnsupportedHeaders,
    InvalidHeaderValue,
    CredentialPattern,
    ConcurrencyExceeded,
    InvalidResponse,
    DuplicateResponseHeaders,
    UnsupportedResponseHeaders,
    ResponseStatusMismatch,
    ResponseTooLarge,
    RedirectEscape,
}

/// Whether any external effect occurred for this operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectorOutcome {
    /// Denied before dispatch: no side effect.
    NoSideEffect,
    /// Admitted: the operation was dispatched (exactly one external effect).
    Dispatched,
    /// Response validated: the upstream response was contract-honoring.
    Completed,
    /// Response contract violated after dispatch: the external effect occurred;
    /// the response was rejected.
    ResponseRejected,
    /// The in-flight deadline passed before the response was consumed: the
    /// dispatch was already initiated (dispatched effect) but the response was
    /// never consumed in time.
    TimedOut,
}

/// Redacted audit record. No credential or guest-payload material is stored
/// (INV-013).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConnectorAudit {
    service: String,
    endpoint_host: String,
    endpoint_port: u16,
    method: String,
    path: String,
    resource: String,
    spec_digest: String,
    decision: AuditDecision,
    reason: DenyClass,
    outcome: ConnectorOutcome,
}

/// Allow or deny for the audit trail.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditDecision {
    Allow,
    Deny,
}

impl ConnectorAudit {
    pub fn decision(&self) -> AuditDecision {
        self.decision
    }

    pub fn reason(&self) -> DenyClass {
        self.reason
    }

    pub fn outcome(&self) -> ConnectorOutcome {
        self.outcome
    }

    /// The fixed host-side injection location. The credential ref is never logged.
    pub fn injection_location(&self) -> &'static str {
        INJECTION_LOCATION
    }

    /// Redacted text for operators (INV-013). Never contains credential bytes,
    /// never contains the credential reference, never contains guest payloads.
    pub fn redacted_summary(&self) -> String {
        format!(
            "service={} endpoint={}:{} method={} path={} resource={} spec_digest={} decision={:?} reason={:?} outcome={:?} injection={}",
            self.service,
            self.endpoint_host,
            self.endpoint_port,
            self.method,
            self.path,
            self.resource,
            self.spec_digest,
            self.decision,
            self.reason,
            self.outcome,
            INJECTION_LOCATION,
        )
    }
}

/// Dispatch failure class. Every failure names its class (INV-013).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConnectorError {
    InvalidSpec { reason: &'static str },
    InvalidAttempt,
    UnsupportedScheme,
    ConnectTunnelRejected,
    AbsoluteFormTarget,
    InvalidTarget,
    PathMismatch,
    MethodMismatch,
    HostMismatch,
    SniMismatch,
    ResourceMismatch,
    BodyTooLarge,
    DuplicateHeaders,
    UnsupportedHeaders,
    InvalidHeaderValue,
    CredentialPattern,
    ConcurrencyExceeded,
    InvalidResponse,
    DuplicateResponseHeaders,
    UnsupportedResponseHeaders,
    ResponseStatusMismatch,
    ResponseTooLarge,
    RedirectEscape,
}

impl ConnectorError {
    pub fn denial_class(&self) -> DenyClass {
        match self {
            Self::InvalidSpec { .. } => DenyClass::InvalidSpec,
            Self::InvalidAttempt => DenyClass::InvalidAttempt,
            Self::UnsupportedScheme => DenyClass::UnsupportedScheme,
            Self::ConnectTunnelRejected => DenyClass::ConnectTunnelRejected,
            Self::AbsoluteFormTarget => DenyClass::AbsoluteFormTarget,
            Self::InvalidTarget => DenyClass::InvalidTarget,
            Self::PathMismatch => DenyClass::PathMismatch,
            Self::MethodMismatch => DenyClass::MethodMismatch,
            Self::HostMismatch => DenyClass::HostMismatch,
            Self::SniMismatch => DenyClass::SniMismatch,
            Self::ResourceMismatch => DenyClass::ResourceMismatch,
            Self::BodyTooLarge => DenyClass::BodyTooLarge,
            Self::DuplicateHeaders => DenyClass::DuplicateHeaders,
            Self::UnsupportedHeaders => DenyClass::UnsupportedHeaders,
            Self::InvalidHeaderValue => DenyClass::InvalidHeaderValue,
            Self::CredentialPattern => DenyClass::CredentialPattern,
            Self::ConcurrencyExceeded => DenyClass::ConcurrencyExceeded,
            Self::InvalidResponse => DenyClass::InvalidResponse,
            Self::DuplicateResponseHeaders => DenyClass::DuplicateResponseHeaders,
            Self::UnsupportedResponseHeaders => DenyClass::UnsupportedResponseHeaders,
            Self::ResponseStatusMismatch => DenyClass::ResponseStatusMismatch,
            Self::ResponseTooLarge => DenyClass::ResponseTooLarge,
            Self::RedirectEscape => DenyClass::RedirectEscape,
        }
    }
}

impl std::fmt::Display for ConnectorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidSpec { reason } => write!(f, "invalid connector spec: {reason}"),
            Self::InvalidAttempt => write!(f, "the attempt is structurally invalid"),
            Self::UnsupportedScheme => write!(f, "the requested scheme is unsupported"),
            Self::ConnectTunnelRejected => write!(f, "CONNECT tunnels are never admitted"),
            Self::AbsoluteFormTarget => write!(f, "absolute-form targets are never admitted"),
            Self::InvalidTarget => write!(f, "the target is not a valid literal path"),
            Self::PathMismatch => {
                write!(f, "the target does not exactly match the approved path")
            }
            Self::MethodMismatch => {
                write!(f, "the method does not exactly match the approved method")
            }
            Self::HostMismatch => {
                write!(f, "the Host does not exactly match the approved endpoint")
            }
            Self::SniMismatch => {
                write!(f, "the SNI does not exactly match the approved endpoint")
            }
            Self::ResourceMismatch => {
                write!(
                    f,
                    "the resource does not exactly match the approved resource"
                )
            }
            Self::BodyTooLarge => write!(f, "the request body exceeds the approved limit"),
            Self::DuplicateHeaders => write!(f, "duplicate header names are not admitted"),
            Self::UnsupportedHeaders => {
                write!(f, "the declared header semantics are not admitted")
            }
            Self::InvalidHeaderValue => write!(f, "a header name or value is invalid"),
            Self::CredentialPattern => write!(
                f,
                "the attempt carries credential material outside the approved boundary"
            ),
            Self::ConcurrencyExceeded => {
                write!(f, "the concurrency bound is already exhausted")
            }
            Self::InvalidResponse => write!(
                f,
                "the response is not a canonical, unambiguous HTTP/1.1 response"
            ),
            Self::DuplicateResponseHeaders => {
                write!(f, "duplicate response headers are not admitted")
            }
            Self::UnsupportedResponseHeaders => {
                write!(f, "the response declares an unsupported header")
            }
            Self::ResponseStatusMismatch => {
                write!(f, "the response status does not match the approved status")
            }
            Self::ResponseTooLarge => write!(f, "the response body exceeds the approved limit"),
            Self::RedirectEscape => write!(f, "redirect responses are never followed"),
        }
    }
}

impl std::error::Error for ConnectorError {}

pub(crate) fn valid_header_value(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_HEADER_VALUE_BYTES {
        return false;
    }
    for &b in value.as_bytes() {
        // No CR/LF, no control bytes except horizontal tab; printable ASCII
        // and tabs only, no raw control bytes.
        if !(b == b'\t' || (0x21..=0x7e).contains(&b)) {
            return false;
        }
    }
    true
}

pub(crate) fn valid_header_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_HEADER_NAME_BYTES {
        return false;
    }
    for &b in name.as_bytes() {
        let ok = matches!(
            b,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^'
                | b'_' | b'`' | b'|' | b'~'
                | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
        );
        if !ok {
            return false;
        }
    }
    true
}

/// Validate the hostile upstream response against the spec contract. Returns
/// `Ok(())` only when the response is a canonical, unambiguous HTTP/1.1
/// response carrying exactly the approved status, a required single
/// content-length and matching body, no redirect escape and no ambiguous
/// framing. Content-type is optional — if present it must be single and its
/// media type allowlisted; parameters are never interpreted.
fn validate_response(response_bytes: &[u8], spec: &ConnectorSpec) -> Result<(), ConnectorError> {
    let mut headers_buf = [httparse::EMPTY_HEADER; 16];
    let mut response = httparse::Response::new(&mut headers_buf);
    let consumed = match response
        .parse(response_bytes)
        .map_err(|_| ConnectorError::InvalidResponse)?
    {
        Status::Complete(consumed) => consumed,
        Status::Partial => return Err(ConnectorError::InvalidResponse),
    };

    // HTTP/1.1 only; other versions are not admitted.
    if response.version != Some(1) {
        return Err(ConnectorError::InvalidResponse);
    }

    let Some(code) = response.code else {
        return Err(ConnectorError::InvalidResponse);
    };

    // Redirect escape: a Location header or any 3xx is refused before any
    // other check, because this connector never follows redirects.
    let mut has_location = false;
    let mut seen_names: HashSet<String> = HashSet::new();
    let mut duplicate = false;
    let mut has_content_length = false;
    let mut has_content_type = false;
    for header in response.headers.iter() {
        let name = header.name.to_ascii_lowercase();
        if name == "location" {
            has_location = true;
            continue;
        }
        if !seen_names.insert(name.clone()) {
            duplicate = true;
        }
        if name == "content-length" {
            has_content_length = true;
        }
        if name == "content-type" {
            has_content_type = true;
        }
    }
    if has_location {
        return Err(ConnectorError::RedirectEscape);
    }
    if (300..=399).contains(&code) {
        return Err(ConnectorError::RedirectEscape);
    }

    if code != spec.expected_status {
        return Err(ConnectorError::ResponseStatusMismatch);
    }

    if duplicate {
        return Err(ConnectorError::DuplicateResponseHeaders);
    }

    // Allowed response header names (Location handled above; everything else
    // is refused). No transfer-encoding, no upgrade, no connection, nothing
    // unknown.
    for header in response.headers.iter() {
        let name = header.name.to_ascii_lowercase();
        if name == "location" {
            continue;
        }
        if name != "content-length" && name != "content-type" {
            return Err(ConnectorError::UnsupportedResponseHeaders);
        }
    }

    if !has_content_length {
        return Err(ConnectorError::InvalidResponse);
    }

    // Content-length: required, single, well-formed, and equal to the body.
    let mut content_length: Option<usize> = None;
    for header in response.headers.iter() {
        if header.name.eq_ignore_ascii_case("content-length") {
            let text =
                std::str::from_utf8(header.value).map_err(|_| ConnectorError::InvalidResponse)?;
            if text.is_empty()
                || !text.bytes().all(|b| b.is_ascii_digit())
                || (text.len() > 1 && text.starts_with('0'))
            {
                return Err(ConnectorError::InvalidResponse);
            }
            let size: usize = text.parse().map_err(|_| ConnectorError::InvalidResponse)?;
            content_length = Some(size);
        }
    }
    let content_length = content_length.ok_or(ConnectorError::InvalidResponse)?;

    // Content-type, if present, must be single and its media type (everything
    // before the first ';', trimmed) must be from a strict allowlist. Parameters
    // (e.g. `charset=utf-8`) are never interpreted, forwarded or normalized —
    // only the media type is checked, so `application/json; charset=utf-8` is
    // admitted, and `text/html; charset=utf-8` is refused (wrong media type).
    // Absent Content-Type is allowed; nothing is rewritten.
    if has_content_type {
        let mut value_found = None;
        for header in response.headers.iter() {
            if header.name.eq_ignore_ascii_case("content-type") {
                value_found = Some(
                    std::str::from_utf8(header.value)
                        .map_err(|_| ConnectorError::InvalidResponse)?,
                );
            }
        }
        let value = value_found.ok_or(ConnectorError::InvalidResponse)?;
        let media_type = value.split(';').next().unwrap_or("").trim();
        if !RESPONSE_CONTENT_TYPES
            .iter()
            .any(|allowed| media_type.eq_ignore_ascii_case(allowed))
        {
            return Err(ConnectorError::UnsupportedResponseHeaders);
        }
    }

    // Body: the bytes remaining after the header block.
    let body_start = consumed;
    let body_len = response_bytes.len() - body_start;
    if content_length != body_len {
        return Err(ConnectorError::InvalidResponse);
    }
    if content_length as u64 > spec.max_response_bytes {
        return Err(ConnectorError::ResponseTooLarge);
    }
    Ok(())
}

/// The restricted connector. One instance owns one approved spec, one
/// in-flight counter and a simulated effects journal (test seam — no live
/// dial here; effects happen in the transport layer).
#[derive(Debug)]
pub struct RestrictedConnector {
    spec: ConnectorSpec,
    in_flight: u32,
    effects: u64,
}

impl RestrictedConnector {
    pub fn new(spec: ConnectorSpec) -> Self {
        Self {
            spec,
            in_flight: 0,
            effects: 0,
        }
    }

    /// The approved specification.
    pub fn spec(&self) -> &ConnectorSpec {
        &self.spec
    }

    /// The spec digest, binding the whole approved tuple. Used in audits.
    pub fn spec_digest(&self) -> String {
        self.spec.digest()
    }

    /// Simulated external effects dispatched: one per admitted attempt.
    pub fn effects(&self) -> u64 {
        self.effects
    }

    /// Current in-flight operations.
    pub fn in_flight(&self) -> u32 {
        self.in_flight
    }

    fn audit(
        &self,
        outcome: ConnectorOutcome,
        reason: DenyClass,
        decision: AuditDecision,
    ) -> ConnectorAudit {
        ConnectorAudit {
            service: self.spec.service.as_str().to_owned(),
            endpoint_host: self.spec.endpoint.host.clone(),
            endpoint_port: self.spec.endpoint.port,
            method: self.spec.method.as_str().to_owned(),
            path: self.spec.path.clone(),
            resource: format!(
                "{}/{}/{}",
                self.spec.resource.namespace(),
                self.spec.resource.owner(),
                self.spec.resource.name()
            ),
            spec_digest: self.spec.digest(),
            decision,
            reason,
            outcome,
        }
    }

    /// Phase 1: validate the attempt against the spec and admit it. The lease
    /// is consumed by `complete`; a leaked lease pins the in-flight slot —
    /// fail closed.
    pub fn admit(&mut self, attempt: &HttpAttempt) -> AdmitOutcome {
        let deny = |error: ConnectorError| AdmitOutcome::Denied {
            audit: self.audit(
                ConnectorOutcome::NoSideEffect,
                error.denial_class(),
                AuditDecision::Deny,
            ),
            error,
        };

        // Structural validity (revalidated through the same helper).
        if let Some(error) = attempt_shape_error(
            &attempt.method,
            &attempt.target,
            &attempt.host,
            &attempt.sni,
            attempt.headers.len(),
        ) {
            return deny(error);
        }

        // Scheme: only TLS is admitted.
        if attempt.scheme != Scheme::Tls {
            return deny(ConnectorError::UnsupportedScheme);
        }

        // CONNECT tunnels are never admitted.
        if attempt.method.eq_ignore_ascii_case("CONNECT") {
            return deny(ConnectorError::ConnectTunnelRejected);
        }

        // Exact method match (case-sensitive).
        let Ok(method) = attempt.method.parse::<HttpMethod>() else {
            return deny(ConnectorError::MethodMismatch);
        };
        if method != self.spec.method {
            return deny(ConnectorError::MethodMismatch);
        }

        // Target shape (absolute-form rejected before shape parsing).
        if attempt.target.contains("://") {
            return deny(ConnectorError::AbsoluteFormTarget);
        }
        if !is_valid_path(&attempt.target) {
            return deny(ConnectorError::InvalidTarget);
        }
        if attempt.target != self.spec.path {
            return deny(ConnectorError::PathMismatch);
        }

        // Host must equal the spec endpoint exactly (case-insensitive DNS rule).
        if !attempt.host.eq_ignore_ascii_case(self.spec.endpoint.host()) {
            return deny(ConnectorError::HostMismatch);
        }

        // SNI must equal the spec endpoint exactly (case-insensitive DNS rule).
        if !attempt.sni.eq_ignore_ascii_case(self.spec.endpoint.host()) {
            return deny(ConnectorError::SniMismatch);
        }

        // Resource must equal the approved resource.
        if attempt.resource != *self.spec.resource() {
            return deny(ConnectorError::ResourceMismatch);
        }

        // Body bound.
        if let Some(bytes) = attempt.request_bytes
            && bytes > self.spec.max_request_bytes
        {
            return deny(ConnectorError::BodyTooLarge);
        }

        // Headers: validated and discarded, never forwarded.
        let mut seen = HashSet::new();
        for (name, value) in &attempt.headers {
            let key = name.to_ascii_lowercase();
            if !seen.insert(key.clone()) {
                return deny(ConnectorError::DuplicateHeaders);
            }
            if !valid_header_name(name) {
                return deny(ConnectorError::InvalidHeaderValue);
            }
            if !matches!(key.as_str(), "accept" | "content-type") {
                return deny(ConnectorError::UnsupportedHeaders);
            }
            if !valid_header_value(value) {
                return deny(ConnectorError::InvalidHeaderValue);
            }
        }

        // Credential-pattern blocking (issue #358): a header that carries
        // token-, JWT- or basic-auth-shaped content is refused before any
        // dispatch, fail closed.
        if let Some(class) = crate::secret_egress::scan_headers(&attempt.headers) {
            let _ = class;
            return deny(ConnectorError::CredentialPattern);
        }

        // Concurrency bound.
        if self.in_flight >= self.spec.max_concurrency {
            return deny(ConnectorError::ConcurrencyExceeded);
        }

        // Admit. The lease binds exactly this capability's approved
        // semantics (the spec digest) — an authorization minted for one
        // capability can never be verified against another.
        self.in_flight += 1;
        self.effects += 1;
        let lease = Lease {
            deadline: Instant::now() + self.spec.timeout,
            capability: self.spec.digest(),
        };
        let audit = self.audit(
            ConnectorOutcome::Dispatched,
            DenyClass::Permitted,
            AuditDecision::Allow,
        );
        AdmitOutcome::Admitted { lease, audit }
    }

    /// Phase 2: consume the lease and validate the hostile upstream response.
    /// The external effect was already initiated at admission; rejection
    /// records the violation but adds no new effect.
    pub fn complete(&mut self, lease: Lease, response_bytes: &[u8]) -> CompletionOutcome {
        // The lease is consumed by value: a second completion cannot happen in
        // safe code. A zero slot would mean an invariant violation — make it
        // loud (debug) instead of saturating silently. An opaque lease id is
        // deferred to #048 wiring; leaked leases still fail closed.
        debug_assert!(self.in_flight > 0, "completion must own an in-flight slot");
        self.in_flight = self.in_flight.saturating_sub(1);
        let now = Instant::now();

        if now > lease.deadline {
            let audit = self.audit(
                ConnectorOutcome::TimedOut,
                DenyClass::Permitted,
                AuditDecision::Allow,
            );
            return CompletionOutcome::TimedOut { audit };
        }

        match validate_response(response_bytes, &self.spec) {
            Ok(()) => {
                let audit = self.audit(
                    ConnectorOutcome::Completed,
                    DenyClass::Permitted,
                    AuditDecision::Allow,
                );
                CompletionOutcome::Completed { audit }
            }
            Err(error) => {
                let audit = self.audit(
                    ConnectorOutcome::ResponseRejected,
                    error.denial_class(),
                    AuditDecision::Allow,
                );
                CompletionOutcome::Rejected { audit, error }
            }
        }
    }
}
