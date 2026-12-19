#![forbid(unsafe_code)]
//! Host-side authorized AWS signing (INV-001/003/005/010/012/013/014).
//!
//! The AWS member of the connector family (#26 admission, #30 injection):
//! for an **admitted** attempt — proven by a capability-bound [`Lease`] —
//! signed with host-held AWS credentials, produce the exact SigV4
//! `Authorization` header set for one approved service/region/account,
//! method, path and host. The guest never receives AWS credentials, never
//! chooses a broader signing scope, and the signed request is finalized
//! host-side before any dispatch.
//!
//! Procedure: AWS Signature Version 4 (SigV4) over vetted RustCrypto `hmac`
//! plus the pinned `sha2`. The canonicalization is validated against the
//! official AWS SigV4 test suite: the `get-vanilla` and `post-vanilla`
//! vectors are pinned byte-for-byte in `tests/issue_032.rs` (upstream-
//! published expected signatures); the suite's `post-x-www-form-urlencoded`
//! shape is additionally covered as a locally-derived consistency value
//! (the adapter always signs `content-length` for non-empty bodies, so it
//! consciously extends that vector's header set rather than reproducing
//! the official value).
//!
//! Refused here, by construction (all explicit named refusals):
//!
//! - **Unsupported variants fail** — streaming transfers
//!   (`UNSIGNED-PAYLOAD`/chunked payloads), presigned URLs
//!   (`X-Amz-Algorithm`/`X-Amz-Signature`/`X-Amz-Expires`), SigV4a
//!   (`X-Amz-Region-Set`), query-string operations and guest-carried custom
//!   signed headers have no producing API; dedicated fail-only methods pin
//!   their denial classes so a caller can never negotiate into one.
//! - **Authorization after admission** — `sign` requires the same
//!   capability-bound `Lease` discipline as the #30 injection gate: a lease
//!   minted for a different spec digest, an expired lease, or an attempt
//!   drifting from the approved capability all refuse.
//! - **No caller scope redirection** — the signed header set, the signing
//!   scope (`<date>/<region>/<service>/aws4_request`) and the endpoint are
//!   fixed by the host-owned plan; nothing guest-visible feeds the
//!   canonical request. Guest-carried headers are never signed and never
//!   introduced into it, and the signed body must be exactly the body the
//!   admitted attempt declared ('payload-length' drift otherwise).
//! - **No credential in error/log/audit** — the secret key and session
//!   token live in an opaque handle (`Debug` prints lengths only). The
//!   signature itself is public material by SigV4 definition; secrets never
//!   are. Audits name service/region/account/endpoint/scope plus
//!   decision/reason/outcome.
//! - **URI discipline** — the canonical URI is the connector-grammar
//!   literal path verbatim (its charset is already a subset of SigV4's
//!   unreserved + `/`); anything needing path normalization or non-ASCII
//!   encoding is refused (`UnsupportedUri`) — the official `get-utf8` and
//!   `get-space` vectors mark exactly this supported/unsupported boundary
//!   and the harness pins them as refusals.
//!
//! What is deliberately **not** done here: the transport dial, TLS
//! establishment and the HTTP write loop; multi-value (duplicate) request
//! headers (the official `get-header-key-duplicate` family is outside the
//! fixed AWS header set this adapter signs); query-string request forms
//! (single-signing of exact-path operations only; S3 capability narrowing
//! is #33). Live AWS federation and STS/token issuing remain UNKNOWN
//! (INV-014): the signing procedure itself is VERIFIED against official
//! vectors at the fixture level.

use crate::authority::Resource;
use crate::connector::{ConnectorSpec, Lease, Scheme};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// A SigV4 signing moment. SigV4 dates need wall-clock time; the host owns
/// the timestamp and tests pass official vector dates exactly.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SigningTimestamp {
    /// Unix epoch seconds (UTC).
    pub epoch_secs: u64,
}

impl SigningTimestamp {
    /// From real wall time. Using this instead of a fixed stamp is a host
    /// decision — the adapter never reads the clock itself.
    pub fn now_utc() -> Self {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_secs();
        Self { epoch_secs: secs }
    }

    /// `YYYYMMDDTHHMMSSZ` — the `x-amz-date` value.
    pub fn amz_datetime(&self) -> String {
        let (y, mo, d, h, mi, s) = self.civil_parts();
        format!("{y:04}{mo:02}{d:02}T{h:02}{mi:02}{s:02}Z")
    }

    /// `YYYYMMDD` — the credential-scope date.
    pub fn amz_date(&self) -> String {
        let (y, mo, d, _, _, _) = self.civil_parts();
        format!("{y:04}{mo:02}{d:02}")
    }

    /// Civil UTC parts from epoch seconds — Howard Hinnant's
    /// `civil_from_days`, the standard epoch-days decomposition.
    fn civil_parts(&self) -> (i64, u32, u32, u32, u32, u32) {
        let days = (self.epoch_secs / 86_400) as i64;
        let secs_of_day = self.epoch_secs % 86_400;
        let z = days + 719_468;
        let era = z / 146_097; // z is always positive here
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let year = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = if month <= 2 { year + 1 } else { year };
        (
            year,
            month as u32,
            day as u32,
            (secs_of_day / 3_600) as u32,
            ((secs_of_day % 3_600) / 60) as u32,
            (secs_of_day % 60) as u32,
        )
    }
}

fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts every key length");
    mac.update(data);
    let out = mac.finalize().into_bytes();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&out);
    bytes
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The host-held AWS credential handle. Not `Clone` (credentials must not
/// silently multiply); `Debug` prints lengths only (INV-013).
pub struct AwsCredential {
    access_key_id: String,
    secret_key: Vec<u8>,
    session_token: Option<Vec<u8>>,
    /// The account scope this credential belongs to — audit binding only,
    /// never an AWS signed field.
    account: String,
}

impl AwsCredential {
    pub fn new(
        access_key_id: impl AsRef<str>,
        secret_key: impl Into<Vec<u8>>,
        session_token: Option<impl Into<Vec<u8>>>,
        account: impl AsRef<str>,
    ) -> Result<Self, AwsSigningError> {
        let access_key_id = access_key_id.as_ref().to_owned();
        let account = account.as_ref().to_owned();
        let secret_key = secret_key.into();
        if access_key_id.is_empty() || access_key_id.len() > 128 {
            return Err(AwsSigningError::InvalidCredential);
        }
        if secret_key.is_empty() || secret_key.len() > 4096 {
            return Err(AwsSigningError::InvalidCredential);
        }
        if account.is_empty() || crate::authority::Workload::new(&account).is_err() {
            return Err(AwsSigningError::InvalidCredential);
        }
        // An empty session token is never a session credential; the optional
        // variant is either a real token or absent.
        let session_token = match session_token.map(Into::into) {
            Some(token) if token.is_empty() => {
                return Err(AwsSigningError::InvalidCredential);
            }
            token => token,
        };
        Ok(Self {
            access_key_id,
            secret_key,
            session_token,
            account,
        })
    }

    fn access_key_id(&self) -> &str {
        &self.access_key_id
    }

    fn session_token(&self) -> Option<&[u8]> {
        self.session_token.as_deref()
    }

    /// The account scope — audit-visible only.
    pub fn account(&self) -> &str {
        &self.account
    }
}

impl std::fmt::Debug for AwsCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwsCredential")
            .field("access_key_id", &"<redacted>")
            .field("secret_key_bytes", &self.secret_key.len())
            .field(
                "session_token_bytes",
                &self.session_token.as_ref().map(|t| t.len()),
            )
            .field("account", &self.account)
            .finish()
    }
}

/// The signed header-set profile the plan uses:
/// - [`HeaderProfile::Standard`]: `host`, `x-amz-date` (+ `content-length`
///   and `content-type` exactly when the approved operation carries a body
///   and a declared type, + `x-amz-security-token` with a session
///   credential). Matches the official generic-service vectors.
/// - [`HeaderProfile::PayloadBound`]: additionally always signs
///   `x-amz-content-sha256` (the S3-style always-signed payload hash).
///
/// There is no mode that signs `UNSIGNED-PAYLOAD`: streaming refuses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeaderProfile {
    Standard,
    PayloadBound,
}

/// A fail-closed refusal class. Every refusal names its class (INV-013).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AwsSigningError {
    InvalidPlan { reason: &'static str },
    InvalidCredential,
    UnsupportedUri { detail: &'static str },
    StreamingUnsupported,
    PresignUnsupported,
    SigV4aUnsupported,
    QueryOpsUnsupported,
    CustomHeadersUnsupported,
    LeaseExpired,
    CapabilityMismatch,
    AccountMismatch,
    AttemptDrift { detail: &'static str },
}

impl AwsSigningError {
    /// The refusal class named in the audit — mirrors [`AwsSigningError`].
    pub fn denial_class(&self) -> DenyClass {
        match self {
            Self::InvalidPlan { .. } => DenyClass::InvalidPlan,
            Self::InvalidCredential => DenyClass::InvalidCredential,
            Self::UnsupportedUri { .. } => DenyClass::UnsupportedUri,
            Self::StreamingUnsupported => DenyClass::StreamingUnsupported,
            Self::PresignUnsupported => DenyClass::PresignUnsupported,
            Self::SigV4aUnsupported => DenyClass::SigV4aUnsupported,
            Self::QueryOpsUnsupported => DenyClass::QueryOpsUnsupported,
            Self::CustomHeadersUnsupported => DenyClass::CustomHeadersUnsupported,
            Self::LeaseExpired => DenyClass::LeaseExpired,
            Self::CapabilityMismatch => DenyClass::CapabilityMismatch,
            Self::AccountMismatch => DenyClass::AccountMismatch,
            Self::AttemptDrift { .. } => DenyClass::AttemptDrift,
        }
    }

    /// The audit detail token for the class. For parameterized classes the
    /// detail is a constant reason string, never input-derived values.
    pub fn detail(&self) -> &'static str {
        match self {
            Self::InvalidPlan { reason }
            | Self::UnsupportedUri { detail: reason }
            | Self::AttemptDrift { detail: reason } => reason,
            Self::InvalidCredential => "credential",
            Self::StreamingUnsupported => "streaming",
            Self::PresignUnsupported => "presign",
            Self::SigV4aUnsupported => "sigv4a",
            Self::QueryOpsUnsupported => "query",
            Self::CustomHeadersUnsupported => "custom-headers",
            Self::LeaseExpired => "lease-expired",
            Self::CapabilityMismatch => "capability-mismatch",
            Self::AccountMismatch => "account-mismatch",
        }
    }
}

impl std::fmt::Display for AwsSigningError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.denial_class_string(), self.detail())
    }
}

impl std::error::Error for AwsSigningError {}

impl AwsSigningError {
    pub(crate) fn denial_class_string(&self) -> &'static str {
        match self {
            Self::InvalidPlan { .. } => "InvalidPlan",
            Self::InvalidCredential => "InvalidCredential",
            Self::UnsupportedUri { .. } => "UnsupportedUri",
            Self::StreamingUnsupported => "StreamingUnsupported",
            Self::PresignUnsupported => "PresignUnsupported",
            Self::SigV4aUnsupported => "SigV4aUnsupported",
            Self::QueryOpsUnsupported => "QueryOpsUnsupported",
            Self::CustomHeadersUnsupported => "CustomHeadersUnsupported",
            Self::LeaseExpired => "LeaseExpired",
            Self::CapabilityMismatch => "CapabilityMismatch",
            Self::AccountMismatch => "AccountMismatch",
            Self::AttemptDrift { .. } => "AttemptDrift",
        }
    }
}

/// Audit reason class — mirrors [`AwsSigningError`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DenyClass {
    Permitted,
    InvalidPlan,
    InvalidCredential,
    UnsupportedUri,
    StreamingUnsupported,
    PresignUnsupported,
    SigV4aUnsupported,
    QueryOpsUnsupported,
    CustomHeadersUnsupported,
    LeaseExpired,
    CapabilityMismatch,
    AccountMismatch,
    AttemptDrift,
}

/// Allow/deny for the audit trail.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Allow,
    Deny,
}

/// Whether a signed request was produced. A denial never produces one and
/// computing a signature has no external side effect — the external effect
/// is the transport dispatch, which is why the outcome vocabulary here is
/// just Signed/Denied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    NoSideEffect,
    Signed,
}

/// Redacted audit record (INV-013) — never secret key, session token or
/// guest payload material.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SigningAudit {
    service: String,
    region: String,
    account: String,
    endpoint: String,
    scope: String,
    decision: Decision,
    reason: DenyClass,
    outcome: Outcome,
    detail: &'static str,
}

impl SigningAudit {
    pub fn decision(&self) -> Decision {
        self.decision
    }

    pub fn reason(&self) -> DenyClass {
        self.reason
    }

    pub fn outcome(&self) -> Outcome {
        self.outcome
    }

    /// Redacted text for operators. Never contains credential parts, guest
    /// payloads or non-constant class details.
    pub fn redacted_summary(&self) -> String {
        format!(
            "service={} region={} account={} endpoint={} scope={} decision={:?} reason={:?} detail={} outcome={:?}",
            self.service,
            self.region,
            self.account,
            self.endpoint,
            self.scope,
            self.decision,
            self.reason,
            self.detail,
            self.outcome,
        )
    }
}

/// The signed, dispatch-ready AWS header set. Immutable; the only secret-
/// adjacent material is the policy-approved signature, public by SigV4
/// definition.
pub struct SignedAwsRequest {
    host: String,
    headers: Vec<(String, String)>,
    payload_hash: String,
}

impl SignedAwsRequest {
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The signed headers in canonical (sorted) order, including the
    /// Authorization header. Host-side dispatch API.
    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }

    /// The payload hash bound into the signature.
    pub fn payload_hash(&self) -> &str {
        &self.payload_hash
    }

    /// The Authorization header value (public material).
    pub fn authorization_header(&self) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == "authorization")
            .map(|(_, v)| v.as_str())
    }
}

impl std::fmt::Debug for SignedAwsRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&str> = self.headers.iter().map(|(n, _)| n.as_str()).collect();
        f.debug_struct("SignedAwsRequest")
            .field("host", &self.host)
            .field("header_names", &names)
            .field("payload_hash", &self.payload_hash)
            .finish()
    }
}

/// The result of signing.
#[derive(Debug)]
pub enum SignOutcome {
    Signed {
        request: SignedAwsRequest,
        audit: SigningAudit,
    },
    Denied {
        audit: SigningAudit,
        error: AwsSigningError,
    },
}

/// The host-owned, per-capability AWS signing plan, derived from the
/// approved `ConnectorSpec` plus the AWS scope. Direct construction is
/// impossible:
/// ```compile_fail
/// use sovereign::aws::AwsSigningPlan;
/// fn no_retarget() {
///     let plan = AwsSigningPlan {
///         spec_digest: "sovereign-connector-v1|...".to_owned(),
///         host: "example.amazonaws.com".to_owned(),
///         method: "GET",
///         target: "/".to_owned(),
///         resource: unimplemented!(),
///         service: "s3".to_owned(),
///         region: "us-east-1".to_owned(),
///         account: "account-a".to_owned(),
///         profile: sovereign::aws::HeaderProfile::Standard,
///         content_type: None,
///     };
///     let _ = plan;
/// }
/// ```
#[derive(Clone, Debug)]
pub struct AwsSigningPlan {
    spec_digest: String,
    host: String,
    method: &'static str,
    target: String,
    resource: Resource,
    service: String,
    region: String,
    account: String,
    profile: HeaderProfile,
    content_type: Option<String>,
}

impl AwsSigningPlan {
    /// The host binds the plan to the approved capability and the AWS
    /// scope. Service and region are validated lower-case AWS tokens.
    pub fn new(
        spec: &ConnectorSpec,
        service: &str,
        region: &str,
        account: &str,
        profile: HeaderProfile,
        content_type: Option<&str>,
    ) -> Result<Self, AwsSigningError> {
        for token in [service, region, account] {
            if token.is_empty()
                || token.len() > 64
                || crate::authority::Workload::new(token).is_err()
            {
                return Err(AwsSigningError::InvalidPlan {
                    reason: "service/region/account must be validated tokens",
                });
            }
        }
        // AWS tokens are lower-case and cannot smuggle SigV4a region-set
        // semantics in through their values.
        if service.chars().any(|c| c.is_ascii_uppercase())
            || region.chars().any(|c| c.is_ascii_uppercase())
        {
            return Err(AwsSigningError::InvalidPlan {
                reason: "service and region are lower-case AWS tokens",
            });
        }
        if service.is_empty() || region.is_empty() {
            return Err(AwsSigningError::InvalidPlan {
                reason: "service and region must be non-empty",
            });
        }
        let content_type = match content_type {
            Some(ct) => {
                if ct.is_empty() || ct.len() > 128 {
                    return Err(AwsSigningError::InvalidPlan {
                        reason: "content_type must be a bounded token",
                    });
                }
                Some(ct.to_owned())
            }
            None => None,
        };
        Ok(Self {
            spec_digest: spec.digest(),
            host: spec.endpoint().host().to_owned(),
            method: spec.method().as_str(),
            target: spec.path().to_owned(),
            resource: spec.resource().clone(),
            service: service.to_owned(),
            region: region.to_owned(),
            account: account.to_owned(),
            profile,
            content_type,
        })
    }

    /// The connector spec digest the plan is bound to.
    pub fn spec_digest(&self) -> &str {
        &self.spec_digest
    }

    pub fn service(&self) -> &str {
        &self.service
    }

    pub fn region(&self) -> &str {
        &self.region
    }

    /// The account scope bound into this plan's audit and constraint set.
    pub fn account(&self) -> &str {
        &self.account
    }

    /// Sign an **admitted** attempt's approved request. The capability is
    /// anchored by the lease (bound at admit to the approved spec digest)
    /// plus full drift revalidation, exactly as the #30 injection gate; the
    /// payload hash comes from the actual host-side body — never a
    /// streaming placeholder.
    pub fn sign(
        &self,
        lease: &Lease,
        attempt: &crate::connector::HttpAttempt,
        credential: &AwsCredential,
        timestamp: SigningTimestamp,
        body: &[u8],
    ) -> SignOutcome {
        let deny = |error: AwsSigningError| {
            let audit = self.audit(credential, timestamp, Decision::Deny, Some(&error));
            SignOutcome::Denied { audit, error }
        };

        // Capability binding first, then the authorized window (INV-005),
        // then the declared binding: a credential minted for another account
        // is not an authorization for this plan's binding.
        if lease.capability() != self.spec_digest {
            return deny(AwsSigningError::CapabilityMismatch);
        }
        if lease.expired() {
            return deny(AwsSigningError::LeaseExpired);
        }
        if credential.account() != self.account {
            return deny(AwsSigningError::AccountMismatch);
        }

        // Attempt drift: every dimension the guest could influence must be
        // exactly the approved one.
        if attempt.method() != self.method {
            return deny(AwsSigningError::AttemptDrift { detail: "method" });
        }
        if attempt.target() != self.target {
            return deny(AwsSigningError::AttemptDrift { detail: "target" });
        }
        if !attempt.host().eq_ignore_ascii_case(&self.host)
            || !attempt.sni().eq_ignore_ascii_case(&self.host)
        {
            return deny(AwsSigningError::AttemptDrift { detail: "endpoint" });
        }
        if attempt.resource() != &self.resource {
            return deny(AwsSigningError::AttemptDrift { detail: "resource" });
        }
        if attempt.scheme() != Scheme::Tls {
            return deny(AwsSigningError::AttemptDrift { detail: "scheme" });
        }

        // Payload binding (review F3): the body signed must be exactly the
        // body the admitted attempt declared.
        let declared = attempt.request_bytes();
        let body_len = body.len() as u64;
        match declared {
            Some(declared) if declared != body_len => {
                return deny(AwsSigningError::AttemptDrift {
                    detail: "payload-length",
                });
            }
            None if !body.is_empty() => {
                return deny(AwsSigningError::AttemptDrift {
                    detail: "payload-length",
                });
            }
            _ => {}
        }

        match self.sign_approved(credential, timestamp, body) {
            Ok(request) => {
                let audit = self.audit(credential, timestamp, Decision::Allow, None);
                SignOutcome::Signed { request, audit }
            }
            Err(error) => {
                let audit = self.audit(credential, timestamp, Decision::Deny, Some(&error));
                SignOutcome::Denied { audit, error }
            }
        }
    }

    /// Signature Version 4 over a host-approved request. Public for vector
    /// validation at the harness level; the capability binding lives in
    /// [`sign`].
    fn sign_approved(
        &self,
        credential: &AwsCredential,
        timestamp: SigningTimestamp,
        body: &[u8],
    ) -> Result<SignedAwsRequest, AwsSigningError> {
        // Canonical URI: the connector-grammar literal path. Its charset is
        // already unreserved-or-slash, so the canonical URI is the path
        // verbatim — but this must be validated, never assumed (e.g. tests
        // of unsupported vectors construct plans through the same grammar;
        // anything else is a bug here, not an acceptance).
        let canonical_uri = self.target.as_str();
        if canonical_uri.is_empty() {
            return Err(AwsSigningError::UnsupportedUri {
                detail: "empty-path",
            });
        }
        if !canonical_uri.starts_with('/') {
            return Err(AwsSigningError::UnsupportedUri {
                detail: "relative-path",
            });
        }
        if !canonical_uri
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'~' | b'/'))
        {
            return Err(AwsSigningError::UnsupportedUri {
                detail: "characters-requiring-encoding",
            });
        }

        // Canonical query string: this adapter signs exact-path operations
        // only; a query form is a different (presigned/query) variant and
        // rejects.
        let canonical_query = "";

        let amz_datetime = timestamp.amz_datetime();
        let amz_date = timestamp.amz_date();
        let scope = format!("{}/{}/{}/aws4_request", amz_date, self.region, self.service);

        // The fixed AWS header set. No guest-carried header is ever signed;
        // no custom header can enter.
        let mut canonical: Vec<(String, String)> = vec![
            ("host".to_owned(), self.host.to_ascii_lowercase()),
            ("x-amz-date".to_owned(), amz_datetime.clone()),
        ];
        let payload_hash = sha256_hex(body);
        if !body.is_empty() {
            canonical.push(("content-length".to_owned(), body.len().to_string()));
        }
        if let Some(content_type) = &self.content_type {
            canonical.push(("content-type".to_owned(), content_type.to_ascii_lowercase()));
        }
        if self.profile == HeaderProfile::PayloadBound {
            canonical.push(("x-amz-content-sha256".to_owned(), payload_hash.clone()));
        }
        if let Some(token) = credential.session_token() {
            // The session token is an AWS-visible header value; it is signed
            // (never URL- or body-embedded).
            let value = std::str::from_utf8(token)
                .map_err(|_| AwsSigningError::InvalidCredential)?
                .to_owned();
            if value.is_empty() {
                return Err(AwsSigningError::InvalidCredential);
            }
            canonical.push(("x-amz-security-token".to_owned(), value));
        }
        // Trim and sort: AWS's canonicalization requires trimmed values and
        // byte order sorting of the lower-cased names.
        for (_, value) in canonical.iter_mut() {
            *value = value.trim().to_owned();
        }
        canonical.sort_by(|a, b| a.0.cmp(&b.0));

        let signed_headers = canonical
            .iter()
            .map(|(n, _)| n.as_str())
            .collect::<Vec<_>>()
            .join(";");
        let canonical_headers = canonical
            .iter()
            .map(|(n, v)| format!("{}:{}\n", n.to_ascii_lowercase(), v))
            .collect::<String>();

        let canonical_request = format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            self.method,
            canonical_uri,
            canonical_query,
            canonical_headers,
            signed_headers,
            payload_hash
        );
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{}\n{}\n{}",
            amz_datetime,
            scope,
            sha256_hex(canonical_request.as_bytes())
        );

        // The SigV4 key-derivation chain. Secret bytes must be UTF-8 text
        // (an AWS secret key is); a lossy conversion would silently alter
        // the key and fail only at AWS-side verification.
        let key_secret = std::str::from_utf8(&credential.secret_key)
            .map_err(|_| AwsSigningError::InvalidCredential)?
            .to_owned();
        let key_secret = format!("AWS4{key_secret}");
        let k_date = hmac_sha256(key_secret.as_bytes(), amz_date.as_bytes());
        let k_region = hmac_sha256(&k_date, self.region.as_bytes());
        let k_service = hmac_sha256(&k_region, self.service.as_bytes());
        let k_signing = hmac_sha256(&k_service, b"aws4_request");
        let signature = hex(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
            credential.access_key_id(),
            scope,
            signed_headers,
            signature
        );

        let mut headers: Vec<(String, String)> = Vec::with_capacity(canonical.len() + 1);
        headers.push(("authorization".to_owned(), authorization));
        for (name, value) in canonical {
            if name == "host" {
                continue; // host is pinned on the request struct, sent by transport
            }
            headers.push((name, value));
        }
        Ok(SignedAwsRequest {
            host: self.host.clone(),
            headers,
            payload_hash,
        })
    }

    // -- Explicit fail-only variant pins ------------------------------------------------
    // These methods exist so unsupported variants have named refusal classes
    // pinned by tests, instead of being impossible-but-untested.

    /// Streaming transfers are unsupported: no chunked or `UNSIGNED-PAYLOAD`
    /// signing exists. Fails closed, always.
    pub fn sign_streaming(#[allow(unused_variables)] &self) -> AwsSigningError {
        AwsSigningError::StreamingUnsupported
    }

    /// Presigned URLs are unsupported: no query-signing API exists, so an
    /// `X-Amz-Expires`/`X-Amz-Algorithm` request form can never be produced.
    /// Fails closed, always.
    pub fn sign_presign(&self) -> AwsSigningError {
        AwsSigningError::PresignUnsupported
    }

    /// SigV4a with `X-Amz-Region-Set` is unsupported. Fails closed, always.
    pub fn sign_region_set(&self) -> AwsSigningError {
        AwsSigningError::SigV4aUnsupported
    }

    /// Query-string operations are unsupported in this adapter (exact-path
    /// operations only). Fails closed, always.
    pub fn sign_query_operation(&self) -> AwsSigningError {
        AwsSigningError::QueryOpsUnsupported
    }

    /// Signing guest/carried custom headers is unsupported — only the fixed
    /// AWS header set participates in the canonical request. Fails closed,
    /// always.
    pub fn sign_custom_headers(&self) -> AwsSigningError {
        AwsSigningError::CustomHeadersUnsupported
    }

    /// The `UNSIGNED-PAYLOAD` streaming hash marker is never accepted: there
    /// is no code path that produces it. Pinned by the streaming refusal and
    /// the payload-hash provenance in [`SignedAwsRequest::payload_hash`].
    pub fn unsigned_payload_supported() -> bool {
        false
    }

    fn audit(
        &self,
        credential: &AwsCredential,
        timestamp: SigningTimestamp,
        decision: Decision,
        error: Option<&AwsSigningError>,
    ) -> SigningAudit {
        SigningAudit {
            service: self.service.clone(),
            region: self.region.clone(),
            account: credential.account().to_owned(),
            endpoint: self.host.clone(),
            scope: format!(
                "{}/{}/{}/aws4_request",
                timestamp.amz_date(),
                self.region,
                self.service
            ),
            decision,
            reason: error
                .map(|e| e.denial_class())
                .unwrap_or(DenyClass::Permitted),
            outcome: if decision == Decision::Allow {
                Outcome::Signed
            } else {
                Outcome::NoSideEffect
            },
            detail: error.map(|e| e.detail()).unwrap_or("none"),
        }
    }
}
