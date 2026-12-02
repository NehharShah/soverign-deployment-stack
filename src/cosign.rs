#![forbid(unsafe_code)]
//! Cosign verification-policy evaluation for artifact admission
//! (INV-001/005/007/014).
//!
//! A signature from the wrong identity or for another artifact must not
//! satisfy deployment verification. `cosign verify` — the
//! existing-tooling boundary — performs the cryptographic checks; this
//! module is the TRUST-POLICY EVALUATOR over its statements, and two
//! inputs live outside the payload (the fresh review's shape-fidelity
//! finding): the Fulcio certificate issuer, and an integrated (Rekor)
//! timestamp for freshness policies — both are supplied by the trusted
//! adapter that invoked cosign, never read from the JSON.
//!
//! The consumed document is the real `payload.SimpleContainerImage`
//! shape cosign emits: `critical.type` must be the literal
//! `"cosign container image signature"`; `critical.identity` carries the
//! signer's CLAIMED identity (`docker-reference`, upstream
//! `ClaimedIdentity`); `critical.image.docker-manifest-digest` is the
//! signed digest; `optional` is an open annotation map (`null` or
//! bounded string values) carried but never interpreted as policy.
//!
//! - **Wrong artifact denies** (`WrongArtifact`): the signed digest must
//!   equal the policy's required `#50` digest exactly.
//! - **Wrong claimed identity and wrong issuer deny** (`WrongIdentity` /
//!   `WrongIssuer`): exact match against the policy.
//! - **Freshness.** Under `Freshness::MaxAgeSeconds(n)` the adapter-supplied
//!   integrated timestamp must parse and satisfy the inclusive bound at
//!   `now` (`MissingTimestamp`/`ExpiredEvidence`); `Freshness::Offline`
//!   consults no timestamp and the record states staleness is UNKNOWN —
//!   never silently fresh (INV-014).
//! - **Missing evidence denies** (`MissingSignature`); EVERY statement
//!   in every document must satisfy the policy — one bad signature
//!   denies the whole evidence set, order-independently.
//! - **Strict statements.** The shared strict-JSON subset (duplicate
//!   keys, escapes refuse); bounded counts and sizes; unknown fields in
//!   `critical` refuse.
//!
//! This module never runs a process, contacts a key server, reads a
//! file, or holds a key (INV-001/005). INV-015: nothing references any
//! provider.

use std::error::Error;
use std::fmt;

use crate::oci::Digest;
use crate::strictjson::{StrictError, StrictParser, StrictValue};

pub const MAX_STATEMENTS: usize = 8;
pub const MAX_STATEMENT_BYTES: usize = 8 * 1024;

const IMAGE_DIGEST_FIELD: &str = "docker-manifest-digest";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CosignError {
    /// No statement at all: signature absence is a denial, never a pass.
    MissingSignature,
    /// The statement's digest is another artifact.
    WrongArtifact,
    /// The signing identity is not the configured one.
    WrongIdentity,
    /// The certificate issuer is not the configured one.
    WrongIssuer,
    /// The evidence is older than the freshness bound.
    ExpiredEvidence,
    /// Freshness mode requires a parseable timestamp and none was found.
    MissingTimestamp,
    /// The statement is not a canonical cosign claim shape.
    MalformedStatement,
    UnknownField {
        object: &'static str,
    },
    DuplicateKey,
    Malformed,
    TooManyStatements {
        limit: usize,
    },
    StatementTooLarge {
        limit: usize,
    },
    /// The policy itself is malformed (empty identity, zero bound).
    InvalidPolicy,
}

impl fmt::Display for CosignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingSignature => {
                write!(f, "no signature statement was present; absence is a denial")
            }
            Self::WrongArtifact => {
                write!(f, "the signature was made for another artifact")
            }
            Self::WrongIdentity => write!(f, "the signature identity is not the configured signer"),
            Self::WrongIssuer => write!(f, "the certificate issuer is not the configured issuer"),
            Self::ExpiredEvidence => write!(f, "the evidence is older than the freshness bound"),
            Self::MissingTimestamp => write!(
                f,
                "freshness policy requires a parseable statement timestamp"
            ),
            Self::MalformedStatement => {
                write!(f, "the statement is not a cosign verification claim")
            }
            Self::UnknownField { object } => write!(
                f,
                "{object} contains an unknown field; unsupported claims are rejected, not ignored"
            ),
            Self::DuplicateKey => write!(
                f,
                "a JSON object carries a duplicate key; the ambiguity refuses"
            ),
            Self::Malformed => write!(f, "input is not well-formed JSON"),
            Self::TooManyStatements { limit } => {
                write!(f, "evidence exceeds the maximum of {limit} statements")
            }
            Self::StatementTooLarge { limit } => {
                write!(
                    f,
                    "a statement exceeds the maximum accepted size of {limit} bytes"
                )
            }
            Self::InvalidPolicy => write!(f, "the trust policy itself is malformed"),
        }
    }
}

impl Error for CosignError {}

/// The freshness policy: either offline (no timestamp consulted; the
/// verification record states staleness is UNKNOWN) or a bounded age.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Freshness {
    Offline,
    MaxAgeSeconds(u64),
}

/// The configured trust policy. Private fields; only a validated
/// constructor exists — an empty identity or a policy for a
/// non-canonical digest cannot exist:
/// ```compile_fail
/// use sovereign::cosign::TrustPolicy;
/// fn empty_signer() {
///     let policy = TrustPolicy {
///         identity: String::new(),
///     };
///     let _ = policy;
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustPolicy {
    identity: String,
    issuer: String,
    required_digest: Digest,
    freshness: Freshness,
}

impl TrustPolicy {
    pub fn new(
        identity: impl AsRef<str>,
        issuer: impl AsRef<str>,
        required_digest: Digest,
        freshness: Freshness,
    ) -> Result<Self, CosignError> {
        let ok = |value: &str| {
            !value.is_empty()
                && value.len() <= 256
                && value.bytes().all(|byte| byte > 0x20 && byte != 0x7f)
        };
        if !ok(identity.as_ref()) || !ok(issuer.as_ref()) {
            return Err(CosignError::InvalidPolicy);
        }
        if let Freshness::MaxAgeSeconds(seconds) = freshness
            && seconds == 0
        {
            return Err(CosignError::InvalidPolicy);
        }
        Ok(Self {
            identity: identity.as_ref().to_owned(),
            issuer: issuer.as_ref().to_owned(),
            required_digest,
            freshness,
        })
    }

    pub fn identity(&self) -> &str {
        &self.identity
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn required_digest(&self) -> &Digest {
        &self.required_digest
    }

    pub fn freshness(&self) -> &Freshness {
        &self.freshness
    }
}

/// The verification record for one conforming statement: the bound
/// digest, the verbatim identity/issuer, and an honest staleness state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedStatement {
    digest: Digest,
    identity: String,
    issuer: String,
    /// The statement timestamp, mapped to the host tick the policy
    /// evaluator was given (present only under a freshness policy).
    age_seconds: Option<u64>,
    /// The verbatim evidence timestamp string (never consulted in
    /// offline mode).
    timestamp: Option<String>,
}

impl VerifiedStatement {
    pub fn digest(&self) -> &Digest {
        &self.digest
    }

    pub fn identity(&self) -> &str {
        &self.identity
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The computed age in seconds, present only under a freshness
    /// policy. In offline mode this is None — staleness is UNKNOWN,
    /// never silently fresh (INV-014).
    pub fn age_seconds(&self) -> Option<u64> {
        self.age_seconds
    }

    /// The verbatim evidence timestamp string when the statement
    /// carried one.
    pub fn timestamp(&self) -> Option<&str> {
        self.timestamp.as_deref()
    }
}

/// The evaluation result: statements of the evidence that satisfied the
/// policy, in evidence order. Empty means the whole evidence set was
/// denied (the `verify` call itself returns the named denial instead).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verification {
    statements: Vec<VerifiedStatement>,
}

impl Verification {
    /// The conforming statements, in evidence order.
    pub fn statements(&self) -> &[VerifiedStatement] {
        &self.statements
    }

    /// Whether at least one statement satisfied the policy. There is no
    /// cryptographically-verified boolean here: cryptographic validity
    /// is cosign's existing-tooling boundary; this record says only
    /// which statements matched the configured trust policy (INV-014).
    pub fn satisfied(&self) -> bool {
        !self.statements.is_empty()
    }

    /// The staleness status: `offline` when no timestamp was consulted,
    /// otherwise the age of the freshest conforming statement.
    pub fn staleness(&self) -> &str {
        match self
            .statements
            .iter()
            .find_map(|statement| statement.age_seconds)
        {
            Some(_) => "evaluated-under-freshness-bound",
            None => "offline-staleness-unknown",
        }
    }
}

/// A parsed claim: the claimed identity, the signed digest, and the
/// optional-annotation count (annotations are carried, never enforced).
struct ParsedClaim {
    claimed_identity: String,
    digest: Digest,
}

/// The literal `critical.type` value real cosign writes.
const PAYLOAD_TYPE: &str = "cosign container image signature";

/// Parse one cosign statement (real `payload.SimpleContainerImage`
/// shape): `critical.type` literal, `critical.identity.docker-reference`
/// (the signer's CLAIMED identity, upstream `ClaimedIdentity`),
/// `critical.image.docker-manifest-digest`, and `optional` as an OPEN
/// annotation map that is either `null` or carries bounded string
/// values — carried, never interpreted as policy.
fn parse_statement(value: &StrictValue) -> Result<ParsedClaim, CosignError> {
    let object = value.object().ok_or(CosignError::MalformedStatement)?;
    for (key, _) in object {
        if !matches!(key.as_str(), "critical" | "optional") {
            return Err(CosignError::UnknownField {
                object: "statement",
            });
        }
    }
    let _ = value
        .field("optional")
        .ok_or(CosignError::MalformedStatement)?;
    let critical = value
        .field("critical")
        .and_then(|value| value.object())
        .ok_or(CosignError::MalformedStatement)?;
    for (key, _) in critical {
        if !matches!(key.as_str(), "type" | "identity" | "image") {
            return Err(CosignError::UnknownField { object: "critical" });
        }
    }
    let payload_type = critical
        .iter()
        .find(|(key, _)| key == "type")
        .and_then(|(_, value)| value.string())
        .ok_or(CosignError::MalformedStatement)?;
    if payload_type != PAYLOAD_TYPE {
        return Err(CosignError::MalformedStatement);
    }
    let identity_object = critical
        .iter()
        .find(|(key, _)| key == "identity")
        .and_then(|(_, value)| value.object())
        .ok_or(CosignError::MalformedStatement)?;
    for (key, _) in identity_object {
        if key != "docker-reference" {
            return Err(CosignError::UnknownField { object: "identity" });
        }
    }
    let claimed_identity = identity_object
        .iter()
        .find(|(key, _)| key == "docker-reference")
        .and_then(|(_, value)| value.string())
        .ok_or(CosignError::MissingSignature)?
        .to_owned();
    let image = critical
        .iter()
        .find(|(key, _)| key == "image")
        .and_then(|(_, value)| value.object())
        .ok_or(CosignError::MalformedStatement)?;
    for (key, _) in image {
        if key != IMAGE_DIGEST_FIELD {
            return Err(CosignError::UnknownField { object: "image" });
        }
    }
    let digest_string = image
        .iter()
        .find(|(key, _)| key == IMAGE_DIGEST_FIELD)
        .and_then(|(_, value)| value.string())
        .ok_or(CosignError::MissingSignature)?;
    let digest = Digest::parse(digest_string).map_err(|_| CosignError::MalformedStatement)?;
    // `optional` is an open map: real signatures carry `null` (no
    // annotations) or annotation claims of arbitrary naming. Values are
    // bounded strings; the map is counted, never interpreted.
    let mut annotations: usize = 0;
    match value.field("optional") {
        Some(optional) if optional.is_null() => {
            // sigstore marshals the annotation map without omitempty;
            // `null` is the common no-annotations case.
        }
        Some(optional) => {
            for (key, item) in optional.object().ok_or(CosignError::MalformedStatement)? {
                bounded_annotation(key)?;
                let _ = item.string().ok_or(CosignError::MalformedStatement)?;
                annotations += 1;
            }
        }
        None => return Err(CosignError::MalformedStatement),
    }
    let _ = annotations; // carried surface; never an enforcement input
    Ok(ParsedClaim {
        claimed_identity,
        digest,
    })
}

fn bounded_annotation(key: &str) -> Result<(), CosignError> {
    if key.is_empty() || key.len() > 128 {
        return Err(CosignError::MalformedStatement);
    }
    Ok(())
}

fn parse_array(input: &[u8]) -> Result<Vec<ParsedClaim>, CosignError> {
    let root = StrictParser::new(input)
        .parse_document()
        .map_err(|error| match error {
            StrictError::DuplicateKey => CosignError::DuplicateKey,
            StrictError::Malformed => CosignError::Malformed,
        })?;
    let array = root.array().ok_or(CosignError::MalformedStatement)?;
    if array.len() > MAX_STATEMENTS {
        return Err(CosignError::TooManyStatements {
            limit: MAX_STATEMENTS,
        });
    }
    array.iter().map(parse_statement).collect()
}

/// Evaluate cosign-verified statements against the trust policy.
/// `certificate_issuer` is the Fulcio certificate issuer the trusted
/// adapter extracted from the verified certificate (the payload never
/// carries it); `integrated_timestamp` is the Rekor integrated time the
/// adapter read (required by freshness policies, never present in the
/// payload). EVERY statement in EVERY document must satisfy the policy:
/// one bad signature denies the whole evidence set.
pub fn verify(
    evidence: &[&[u8]],
    policy: &TrustPolicy,
    certificate_issuer: &str,
    integrated_timestamp: Option<u64>,
    now: u64,
) -> Result<Verification, CosignError> {
    if certificate_issuer.is_empty() {
        return Err(CosignError::InvalidPolicy);
    }
    if evidence.is_empty() {
        return Err(CosignError::MissingSignature);
    }
    if evidence.len() > MAX_STATEMENTS {
        return Err(CosignError::TooManyStatements {
            limit: MAX_STATEMENTS,
        });
    }
    // Freshness requires the integrated timestamp; absence under a
    // freshness policy is a named denial (INV-014: UNKNOWN staleness
    // never silently counts as fresh).
    let issued = match policy.freshness {
        Freshness::Offline => None,
        Freshness::MaxAgeSeconds(_) => {
            Some(integrated_timestamp.ok_or(CosignError::MissingTimestamp)?)
        }
    };
    let mut statements: Vec<VerifiedStatement> = Vec::new();
    for statement_bytes in evidence {
        if statement_bytes.len() > MAX_STATEMENT_BYTES {
            return Err(CosignError::StatementTooLarge {
                limit: MAX_STATEMENT_BYTES,
            });
        }
        for claim in parse_array(statement_bytes)? {
            // Wrong artifact denies before anything else: a signature
            // for another artifact is never usable, whatever its
            // claimed identity says.
            if claim.digest != *policy.required_digest() {
                return Err(CosignError::WrongArtifact);
            }
            if claim.claimed_identity != policy.identity {
                return Err(CosignError::WrongIdentity);
            }
            if certificate_issuer != policy.issuer {
                return Err(CosignError::WrongIssuer);
            }
            let age_seconds = match (policy.freshness.clone(), issued) {
                (Freshness::Offline, _) => None,
                (Freshness::MaxAgeSeconds(max_age), Some(issued)) => {
                    if issued > now || now - issued > max_age {
                        return Err(CosignError::ExpiredEvidence);
                    }
                    Some(now - issued)
                }
                (Freshness::MaxAgeSeconds(_), None) => {
                    return Err(CosignError::MissingTimestamp);
                }
            };
            statements.push(VerifiedStatement {
                digest: claim.digest,
                identity: claim.claimed_identity,
                issuer: certificate_issuer.to_owned(),
                age_seconds,
                timestamp: None,
            });
        }
    }
    if statements.is_empty() {
        // A zero-statement document is absence of signature: a denial,
        // never an empty pass.
        return Err(CosignError::MissingSignature);
    }
    Ok(Verification { statements })
}

/// Convenience wrapper: one evidence document.
pub fn verify_one(
    statement_bytes: &[u8],
    policy: &TrustPolicy,
    certificate_issuer: &str,
    integrated_timestamp: Option<u64>,
    now: u64,
) -> Result<Verification, CosignError> {
    verify(
        &[statement_bytes],
        policy,
        certificate_issuer,
        integrated_timestamp,
        now,
    )
}
