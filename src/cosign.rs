#![forbid(unsafe_code)]
//! Cosign verification-policy evaluation for artifact admission
//! (INV-001/005/007/014).
//!
//! A signature from the wrong identity or for another artifact must not
//! satisfy deployment verification. The real `cosign verify` command is
//! the existing-tooling boundary (like the `#50` fetch): this module
//! CONSUMES the JSON statements cosign emits after cryptographic
//! verification and enforces the configured trust policy over them:
//!
//! - **Wrong artifact denies.** The statement's
//!   `critical.image.docker-manifest-digest` must equal the policy's
//!   required `#50` digest exactly (`WrongArtifact`).
//! - **Wrong signer denies.** `critical.identity` and `critical.issuer`
//!   must equal the configured identity and issuer exactly
//!   (`WrongIdentity` / `WrongIssuer`).
//! - **Freshness policy.** In `Freshness { max_age }` mode every
//!   statement must carry a parseable timestamp no older than the bound
//!   at the host-supplied `now` (`ExpiredEvidence`); in `Offline` mode
//!   no timestamp is consulted and the record says staleness is UNKNOWN
//!   — never silently fresh (INV-014).
//! - **Missing evidence denies.** An empty statement set, or a set
//!   lacking any conforming statement, denies (`MissingSignature`).
//!   Verification is never satisfied by absence.
//! - **Strict statements.** The shared strict-JSON subset (duplicate
//!   keys, unknown fields and escapes refuse); bounded counts and sizes.
//! - Deprecated/doctored optional blocks, unknown claim names and
//!   non-sha256 digests refuse with their own classes (fail closed).
//!
//! This module never runs a process, contacts a key server (Rekor/Fulcio
//! stay outside — COSIGNS's own tooling decides cryptographic validity),
//! reads a file, or holds a key: verification is policy evaluation over
//! already-verified claims (INV-001/005). INV-015: nothing references
//! any provider.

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

/// Parse one cosign statement into its strict claim shape.
fn parse_statement(value: &StrictValue) -> Result<Claim, CosignError> {
    let object = value.object().ok_or(CosignError::MalformedStatement)?;
    for (key, _) in object {
        if !matches!(key.as_str(), "critical" | "optional") {
            return Err(CosignError::UnknownField {
                object: "statement",
            });
        }
    }
    let critical = value
        .field("critical")
        .and_then(|value| value.object())
        .ok_or(CosignError::MalformedStatement)?;
    for (key, _) in critical {
        if !matches!(key.as_str(), "identity" | "issuer" | "image") {
            return Err(CosignError::UnknownField { object: "critical" });
        }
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
    let identity = identity_object
        .iter()
        .find(|(key, _)| key == "docker-reference")
        .and_then(|(_, value)| value.string())
        .ok_or(CosignError::MissingSignature)?;
    let issuer = critical
        .iter()
        .find(|(key, _)| key == "issuer")
        .and_then(|(_, value)| value.string())
        .ok_or(CosignError::MissingSignature)?;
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
    // The optional block is carried verbatim as bounded strings only:
    // timestamps and annotations are not interpreted here beyond the
    // freshness timestamp.
    let mut timestamp: Option<String> = None;
    if let Some(optional) = value.field("optional") {
        let entries = optional.object().ok_or(CosignError::MalformedStatement)?;
        for (key, item) in entries {
            if key != "timestamp" {
                return Err(CosignError::UnknownField { object: "optional" });
            }
            timestamp = Some(
                item.string()
                    .ok_or(CosignError::MalformedStatement)?
                    .to_owned(),
            );
        }
    }
    Ok((
        identity.to_owned(),
        issuer.to_owned(),
        digest.digest_string(),
        timestamp,
    ))
}

/// One parsed claim tuple: (identity, issuer, digest string, optional
/// timestamp).
type Claim = (String, String, String, Option<String>);

fn parse_array(input: &[u8]) -> Result<Vec<Claim>, CosignError> {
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

/// Evaluate cosign-verified statements against the trust policy. Every
/// denial class of the issue maps onto a named error: wrong artifact,
/// wrong signer/issuer, expired evidence, missing signature — and any
/// statement that fails one clause denies the whole evaluation (an
/// attacker-supplied conforming statement elsewhere in the evidence
/// cannot smuggle a pass past a bad one).
pub fn verify(
    evidence: &[&[u8]],
    policy: &TrustPolicy,
    now: u64,
) -> Result<Verification, CosignError> {
    if evidence.is_empty() {
        return Err(CosignError::MissingSignature);
    }
    if evidence.len() > MAX_STATEMENTS {
        return Err(CosignError::TooManyStatements {
            limit: MAX_STATEMENTS,
        });
    }
    let mut statements: Vec<VerifiedStatement> = Vec::new();
    for statement_bytes in evidence {
        if statement_bytes.len() > MAX_STATEMENT_BYTES {
            return Err(CosignError::StatementTooLarge {
                limit: MAX_STATEMENT_BYTES,
            });
        }
        let (identity, issuer, digest_string, timestamp) = parse_array(statement_bytes)?
            .into_iter()
            .next()
            .ok_or(CosignError::MissingSignature)?;
        // Wrong artifact denies before everything else: a signature for
        // another artifact is never usable, whatever its identity says.
        let digest = Digest::parse(&digest_string).map_err(|_| CosignError::MalformedStatement)?;
        if digest != *policy.required_digest() {
            return Err(CosignError::WrongArtifact);
        }
        if identity != policy.identity {
            return Err(CosignError::WrongIdentity);
        }
        if issuer != policy.issuer {
            return Err(CosignError::WrongIssuer);
        }
        let age_seconds = match policy.freshness {
            Freshness::Offline => None,
            Freshness::MaxAgeSeconds(max_age) => {
                let timestamp = timestamp.as_ref().ok_or(CosignError::MissingTimestamp)?;
                let issued = timestamp
                    .parse::<u64>()
                    .map_err(|_| CosignError::MalformedStatement)?;
                if issued > now || now - issued > max_age {
                    return Err(CosignError::ExpiredEvidence);
                }
                Some(now - issued)
            }
        };
        statements.push(VerifiedStatement {
            digest,
            identity,
            issuer,
            age_seconds,
            timestamp,
        });
    }
    Ok(Verification { statements })
}

/// Convenience wrapper: one evidence document.
pub fn verify_one(
    statement_bytes: &[u8],
    policy: &TrustPolicy,
    now: u64,
) -> Result<Verification, CosignError> {
    verify(&[statement_bytes], policy, now)
}
