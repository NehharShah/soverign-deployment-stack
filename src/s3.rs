#![forbid(unsafe_code)]
//! S3 bucket/prefix/operation capability narrowing (INV-001/003/005/010/012/014).
//!
//! The S3 member of the connector family: narrow the #32 SigV4 adapter to
//! exactly one declared bucket, one declared key prefix, the get/put object
//! operations, and one size budget. Everything the architecture forbids for
//! a "broad S3 client" refuses here by construction:
//!
//! - **Alternate bucket / access point / path-style / accelerate / other
//!   regions refuse.** The gate derives the bucket from the approved
//!   endpoint host, which must parse as exactly
//!   `<bucket>.s3.<region>.amazonaws.com` for the pinned region — never an
//!   access-point alias, never path-style, never an accelerate or
//!   cross-region alias.
//! - **Prefix traversal and encoding refuse.** The authorized key space is
//!   the declared prefix itself or below it, over the connector's literal
//!   key grammar (no percent-encoding — there is nothing to decode; no dot
//!   segments to climb with; no backslash or doubled-slash ambiguity).
//! - **Delete and list refuse.** The gate exists for Get/Put-Object only;
//!   the other operations are fail-only pinned methods with named classes.
//! - **Oversized objects refuse.** The declared PUT size budget is
//!   host-owned; a request above it refuses before signing.
//! - **Credential/scope discipline is inherited** from #32: capability-
//!   bound lease, account binding, expiry and payload-length drift all
//!   still refuse, and secrets never reach any output surface.
//!
//! What is deliberately **not** done here: live S3 behavior — bucket
//! policies, AWS-side request authorization, region resolution, access
//! points at AWS — are service properties (UNKNOWN, INV-014). The signing
//! math itself is #32's vector-verified procedure, unchanged.
//!
//! Honest status: capability enforcement VERIFIED at the fixture level;
//! live S3 UNKNOWN; delete/list UNSUPPORTED at this boundary.

use crate::aws::{AwsCredential, AwsSigningPlan, HeaderProfile, SigningTimestamp};
use crate::connector::{ConnectorSpec, HttpMethod};

/// S3's own key size bound. In practice the connector path grammar (512
/// bytes) caps requests earlier; this bound is the S3-true limit.
const MAX_KEY_BYTES: usize = 1024;
const MAX_PREFIX_BYTES: usize = 1024;
const MIN_BUCKET_BYTES: usize = 3;
const MAX_BUCKET_BYTES: usize = 63;

/// Which object operations this capability may reach. The capability has
/// no "any operation" form, and no delete/list form.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum S3Operation {
    GetObject,
    PutObject { max_object_bytes: u64 },
}

/// A fail-closed refusal class for the S3 capability layer. Signing-side
/// refusals (capability/expiry/account/drift) surface through this enum's
/// `Signing` variant with their #32 classes intact.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum S3SigningError {
    InvalidCapability { reason: &'static str },
    UnsupportedOperation,
    DeleteUnsupported,
    ListUnsupported,
    UnsupportedEndpoint { detail: &'static str },
    KeyOutsidePrefix,
    KeyGrammar,
    OversizedObject,
    UndeclaredPutSize,
    Signing(crate::aws::AwsSigningError),
}

impl S3SigningError {
    pub fn denial_class(&self) -> DenyClass {
        match self {
            Self::InvalidCapability { .. } => DenyClass::InvalidCapability,
            Self::UnsupportedOperation => DenyClass::UnsupportedOperation,
            Self::DeleteUnsupported => DenyClass::DeleteUnsupported,
            Self::ListUnsupported => DenyClass::ListUnsupported,
            Self::UnsupportedEndpoint { .. } => DenyClass::UnsupportedEndpoint,
            Self::KeyOutsidePrefix => DenyClass::KeyOutsidePrefix,
            Self::KeyGrammar => DenyClass::KeyGrammar,
            Self::OversizedObject => DenyClass::OversizedObject,
            Self::UndeclaredPutSize => DenyClass::UndeclaredPutSize,
            Self::Signing(inner) => match inner.denial_class() {
                crate::aws::DenyClass::CapabilityMismatch => DenyClass::CapabilityMismatch,
                crate::aws::DenyClass::LeaseExpired => DenyClass::LeaseExpired,
                crate::aws::DenyClass::AccountMismatch => DenyClass::AccountMismatch,
                crate::aws::DenyClass::AttemptDrift => DenyClass::AttemptDrift,
                _ => DenyClass::SigningRejection,
            },
        }
    }

    /// A constant audit detail.
    pub fn detail(&self) -> &'static str {
        match self {
            Self::InvalidCapability { reason } => reason,
            Self::UnsupportedOperation => "operation",
            Self::DeleteUnsupported => "delete",
            Self::ListUnsupported => "list",
            Self::UnsupportedEndpoint { detail } => detail,
            Self::KeyOutsidePrefix => "key-prefix",
            Self::KeyGrammar => "key-grammar",
            Self::OversizedObject => "oversized",
            Self::UndeclaredPutSize => "put-size-undeclared",
            Self::Signing(inner) => inner.detail(),
        }
    }
}

impl std::fmt::Display for S3SigningError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Constant-text Display: class name plus constant detail, never
        // input-derived values (INV-013).
        let class = match self {
            Self::InvalidCapability { .. } => "InvalidCapability",
            Self::UnsupportedOperation => "UnsupportedOperation",
            Self::DeleteUnsupported => "DeleteUnsupported",
            Self::ListUnsupported => "ListUnsupported",
            Self::UnsupportedEndpoint { .. } => "UnsupportedEndpoint",
            Self::KeyOutsidePrefix => "KeyOutsidePrefix",
            Self::KeyGrammar => "KeyGrammar",
            Self::OversizedObject => "OversizedObject",
            Self::UndeclaredPutSize => "UndeclaredPutSize",
            Self::Signing(inner) => inner.denial_class_string(),
        };
        write!(f, "{class} ({})", self.detail())
    }
}

impl std::error::Error for S3SigningError {}

/// Audit reason class — mirrors [`S3SigningError`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DenyClass {
    Permitted,
    InvalidCapability,
    UnsupportedOperation,
    DeleteUnsupported,
    ListUnsupported,
    UnsupportedEndpoint,
    KeyOutsidePrefix,
    KeyGrammar,
    OversizedObject,
    UndeclaredPutSize,
    CapabilityMismatch,
    LeaseExpired,
    AccountMismatch,
    AttemptDrift,
    SigningRejection,
}

/// The host-owned S3 capability: one ("service", "region", "account") scope
/// common with #32 plus the S3-bound bucket/prefix/operation/budget.
/// Direct construction is impossible:
/// ```compile_fail
/// use sovereign::s3::{S3Capability};
/// fn no_escape() {
///     let capability = S3Capability {
///         bucket: "other-bucket".to_owned(),
///         prefix: "/".to_owned(),
///         operation: sovereign::s3::S3Operation::GetObject,
///         region: "us-east-1".to_owned(),
///         account: "account-a".to_owned(),
///         signing: unimplemented!(),
///     };
///     let _ = capability;
/// }
/// ```
#[derive(Clone, Debug)]
pub struct S3Capability {
    /// The bucket parsed and validated from the approved host.
    bucket: String,
    prefix: String,
    operation: S3Operation,
    region: String,
    account: String,
    /// The #32 signing plan for the approved capability, service "s3",
    /// `PayloadBound` profile (S3 always signs the payload hash).
    signing: crate::aws::AwsSigningPlan,
}

impl S3Capability {
    /// Derive the S3 capability from the approved spec. The spec's host
    /// must be exactly `<bucket>.s3.<region>.amazonaws.com`; its method
    /// must match the declared S3 operation; its path must be within the
    /// declared prefix per the literal key grammar. PUT operations use the
    /// connector's `PutObject` method mapping — see the harness for the
    /// wire-accurate flow. The size budget is host-owned (PUT only).
    pub fn new(
        spec: &ConnectorSpec,
        operation: S3Operation,
        region: &str,
        account: &str,
        prefix: &str,
    ) -> Result<Self, S3SigningError> {
        // Spec-level method law: only the object methods may be narrowed.
        match operation {
            S3Operation::GetObject => {
                if spec.method() != HttpMethod::Get {
                    return Err(S3SigningError::InvalidCapability {
                        reason: "get-object requires a GET spec",
                    });
                }
            }
            S3Operation::PutObject { .. } => {
                if spec.method() != HttpMethod::Put {
                    return Err(S3SigningError::InvalidCapability {
                        reason: "put-object requires a PUT spec",
                    });
                }
            }
        }

        // Virtual-hosted S3 endpoint, pinned region. Note: `Endpoint::new`
        // (#26 case-insensitive DNS rule) has already lower-cased the host,
        // so an uppercase spelling of the approved endpoint canonicalizes to
        // the same capability before this layer sees it — the S3 bucket
        // grammar below still enforces lower-case names on what it parses.
        let host = spec.endpoint().host();
        let bucket =
            parse_bucket_from_host(host, region).ok_or(S3SigningError::UnsupportedEndpoint {
                detail: "not-a-virtual-hosted-bucket-endpoint",
            })?;
        if crate::authority::Workload::new(region).is_err()
            || crate::authority::Workload::new(account).is_err()
        {
            return Err(S3SigningError::InvalidCapability {
                reason: "region/account must be validated tokens",
            });
        }
        if region.chars().any(|c| c.is_ascii_uppercase()) {
            return Err(S3SigningError::InvalidCapability {
                reason: "region is a lower-case AWS token",
            });
        }

        // Prefix: the declared prefix must itself live in the literal key
        // namespace (it may end at a segment boundary — trailing '/' is a
        // prefix ending, not a key ending), and it must be narrower than
        // the whole bucket: the bare "/" prefix (every key, list-shaped GET
        // forms) is not a capability this layer declares.
        validate_prefix(prefix).map_err(|_| S3SigningError::KeyGrammar)?;
        if prefix == "/" {
            return Err(S3SigningError::KeyGrammar);
        }
        // The spec path must itself be inside the prefix: the approved
        // capability only ever names prefix-resident targets.
        let spec_path = spec.path();
        validate_key(spec_path).map_err(|_| S3SigningError::KeyGrammar)?;
        if !key_within_prefix(spec_path, prefix) {
            return Err(S3SigningError::KeyOutsidePrefix);
        }

        // Operation/budget fold into the signed plan: the #32 plan pins the
        // spec's own wire method (GET for Get-Object, PUT for Put-Object).
        // S3 signs the payload hash always (PayloadBound).
        let signing = AwsSigningPlan::new(
            spec,
            "s3",
            region,
            account,
            HeaderProfile::PayloadBound,
            None,
        )
        .map_err(S3SigningError::Signing)?;

        Ok(Self {
            bucket,
            prefix: prefix.to_owned(),
            operation,
            region: region.to_owned(),
            account: account.to_owned(),
            signing,
        })
    }

    /// The declared account scope of this capability.
    pub fn account(&self) -> &str {
        &self.account
    }

    /// The validated bucket.
    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// The declared region.
    pub fn region(&self) -> &str {
        &self.region
    }

    /// Enforce the S3 capability constraints, then delegate to the #32
    /// signing plan. Authorization happens in this order: operation budget
    /// (PUT size), key prefix containment and grammar, then the signing
    /// plan's own capability/expiry/account/drift refusals.
    pub fn authorize_and_sign(
        &self,
        lease: &crate::connector::Lease,
        attempt: &crate::connector::HttpAttempt,
        credential: &AwsCredential,
        timestamp: SigningTimestamp,
        body: &[u8],
    ) -> Result<crate::aws::SignedAwsRequest, S3SigningError> {
        // PUT: the declared object size must exist and be within the
        // budget. An undeclared PUT (zero-byte object semantics at S3) is
        // refused — the capability narrows to sizes the host declared.
        if let S3Operation::PutObject { max_object_bytes } = self.operation {
            let Some(declared) = attempt.request_bytes() else {
                return Err(S3SigningError::UndeclaredPutSize);
            };
            if declared > max_object_bytes {
                return Err(S3SigningError::OversizedObject);
            }
        }

        // The attempt's literal target must be the approved prefix or below
        // it, with the connector key grammar. Guest-shaped escape attempts
        // are refused here, never normalized into a reachable key.
        let target = attempt.target();
        validate_key(target).map_err(|_| S3SigningError::KeyGrammar)?;
        if !key_within_prefix(target, &self.prefix) {
            return Err(S3SigningError::KeyOutsidePrefix);
        }

        // Signing (capability bound, account checked, expiry, drift,
        // payload length — all as #32).
        self.signing
            .sign(lease, attempt, credential, timestamp, body)
            .into_result()
    }

    /// Delete-Object is unsupported. Fails closed, always.
    pub fn delete_object(&self) -> S3SigningError {
        S3SigningError::DeleteUnsupported
    }

    /// ListObjects/ListObjectsV2 are unsupported. Fails closed, always.
    pub fn list_objects(&self) -> S3SigningError {
        S3SigningError::ListUnsupported
    }
}

/// Parse and validate the bucket out of a virtual-hosted S3 endpoint host
/// pinned to one region: `<bucket>.s3.<region>.amazonaws.com`. Anything
/// else (path-style, access points, accelerate, dualstack, other regions)
/// refuses.
fn parse_bucket_from_host(host: &str, region: &str) -> Option<String> {
    // Case-sensitive parse: the S3 bucket grammar is lower-case, so no
    // case-normalization happens here.
    let suffix = format!(".s3.{region}.amazonaws.com");
    let bucket = host.strip_suffix(&suffix)?;
    if bucket.is_empty()
        || bucket.len() < MIN_BUCKET_BYTES
        || bucket.len() > MAX_BUCKET_BYTES
        || !valid_bucket_name(bucket)
    {
        return None;
    }
    Some(bucket.to_owned())
}

/// Validate an S3 bucket name: 3..=63 bytes, lowercase alphanumerics, dots
/// and hyphens, alphanumeric start and end, no adjacent dots, and not shaped
/// like an IPv4 address.
fn valid_bucket_name(bucket: &str) -> bool {
    let bytes = bucket.as_bytes();
    if bytes.len() < MIN_BUCKET_BYTES || bytes.len() > MAX_BUCKET_BYTES {
        return false;
    }
    if !bucket
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
    {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric()
        || !bytes[bytes.len() - 1].is_ascii_alphanumeric()
        || bucket.contains("..")
    {
        return false;
    }
    // Not an IPv4 shape.
    !(bucket.split('.').count() == 4
        && bucket
            .split('.')
            .all(|label| label.bytes().all(|b| b.is_ascii_digit())))
}

/// Validate an S3 key path under the connector's literal grammar: a
/// leading '/', 0..=1024 key bytes from the print-safe set, no dot
/// segments, no percent-encoding, no backslashes, no doubled or trailing
/// slashes.
fn validate_key(path: &str) -> Result<(), ()> {
    validate_key_path(path, false)
}

/// Validate a prefix path: same grammar with the trailing '/' boundary
/// allowed, the whole-bucket "/" prefix excluded (see `S3Capability::new`),
/// and bounded by the connector path cap in practice.
fn validate_prefix(path: &str) -> Result<(), ()> {
    if path.len() > MAX_PREFIX_BYTES {
        return Err(());
    }
    validate_key_path(path, true)
}

fn validate_key_path(path: &str, allow_trailing_slash: bool) -> Result<(), ()> {
    if path.is_empty() || !path.starts_with('/') {
        return Err(());
    }
    // The empty key ("// the bucket root path") is not an object key and
    // never reaches get/put-object semantics.
    if path == "/" {
        return Err(());
    }
    let key = &path[1..];
    if key.len() > MAX_KEY_BYTES {
        return Err(());
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'~' | b'/'))
    {
        return Err(());
    }
    if !allow_trailing_slash && key.ends_with('/') {
        return Err(());
    }
    if key.contains("//") {
        return Err(());
    }
    if key
        .split('/')
        .any(|segment| segment == "." || segment == "..")
    {
        return Err(());
    }
    Ok(())
}

/// Whether a (already grammar-valid) path is inside the prefix: equal to
/// it, or below it at a real segment boundary. For a '/'-terminated prefix
/// this is a byte rule (the boundary is built in); for a slash-less prefix
/// the next path byte must be '/' — a raw `starts_with` would accept
/// sibling prefixes ("/2026" vs "/2026sibling").
fn key_within_prefix(path: &str, prefix: &str) -> bool {
    if path == prefix {
        return true;
    }
    if !path.starts_with(prefix) {
        return false;
    }
    prefix.ends_with('/') || path.as_bytes().get(prefix.len()) == Some(&b'/')
}

impl crate::aws::SignOutcome {
    /// Map the #32 outcome into this layer, preserving the signing error
    /// classes.
    fn into_result(self) -> Result<crate::aws::SignedAwsRequest, S3SigningError> {
        match self {
            crate::aws::SignOutcome::Signed { request, .. } => Ok(request),
            crate::aws::SignOutcome::Denied { error, .. } => Err(S3SigningError::Signing(error)),
        }
    }
}
