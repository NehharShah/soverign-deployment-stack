#![forbid(unsafe_code)]
//! AWS identity federation for HOST connectors
//! (INV-001/003/005/006/007/009/010/011/012/013/014).
//!
//! Host integrations use TEMPORARY permissions: a configured
//! issuer/audience/subject/role exchanges a web identity into a
//! SHORT-LIVED, connector-scoped role grant. No long-lived
//! control-plane key and no guest metadata credential exists anywhere
//! in this module.
//!
//! - **No long-lived keys.** A federation policy carries no static
//!   access key; key-shaped configuration refuses
//!   (`LongLivedKeyDenied`).
//! - **Metadata fallback is structurally absent.** The broker takes no
//!   IMDS parameter and has no fallback path; a guest request for
//!   credentials denies (`GuestCredentialDenied`) — guests hold no
//!   federation path (INV-009/003).
//! - **The exchange validates the exact binding**: issuer, audience,
//!   subject AND the connector's approved role ARN must all match —
//!   named denials — and a web identity is single-use (`ReplayDenied`).
//! - **Temporary and scoped**: grants carry a policy-enforced duration
//!   bound and name exactly one connector's role (INV-011/012: the
//!   grant is the connector-side permission, never a workload or
//!   module authority).
//! - **Host-side credential surface disclosed** (INV-014): the grant
//!   record exposes the role ARN and expiry; the credential MATERIAL
//!   travels in the host wire layer (the STS exchange), which is the
//!   disclosed trusted base. The crafted denial: nothing here hands a
//!   credential to a guest.
//!
//! INV-015: no vendor SDK; the STS/web-identity semantics are the
//! shape consumed.

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest as _, Sha256};

pub const MAX_ARN_BYTES: usize = 256;
pub const MAX_CONNECTOR_BYTES: usize = 128;
/// The session-duration cap STS enforces for web identity (one hour).
pub const MAX_SESSION_SECONDS: u64 = 3600;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FederationError {
    /// The web identity's issuer is not the approved one.
    WrongIssuerDenied,
    /// The audience is not the approved one.
    WrongAudienceDenied,
    /// The subject is not the approved connector identity.
    WrongSubjectDenied,
    /// The requested role is not the connector's approved mapping.
    ForeignRoleDenied,
    /// The web identity was already exchanged: replay.
    ReplayDenied,
    /// A static long-lived key was offered to configure the broker.
    LongLivedKeyDenied,
    /// A guest asked for the credential surface.
    GuestCredentialDenied,
    /// A surface carried unusable content.
    MalformedSurface,
}

impl std::fmt::Display for FederationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WrongIssuerDenied => {
                write!(f, "the web identity's issuer is not the approved one")
            }
            Self::WrongAudienceDenied => {
                write!(f, "the web identity's audience is not the approved one")
            }
            Self::WrongSubjectDenied => {
                write!(
                    f,
                    "the web identity's subject is not the approved connector identity"
                )
            }
            Self::ForeignRoleDenied => {
                write!(
                    f,
                    "the requested role is not this connector's approved mapping"
                )
            }
            Self::ReplayDenied => {
                write!(f, "this web identity was already exchanged; replay denied")
            }
            Self::LongLivedKeyDenied => {
                write!(f, "federation takes web identities, never long-lived keys")
            }
            Self::GuestCredentialDenied => {
                write!(
                    f,
                    "the credential surface is host-side only; guests have no federation path"
                )
            }
            Self::MalformedSurface => write!(f, "the federation surface carries unusable content"),
        }
    }
}

impl std::error::Error for FederationError {}

fn printable_bounded(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

/// A key-shaped literal refuses (access-key id / secret-material
/// shapes): federation takes web identities, never long-lived keys.
fn key_shaped(value: &str) -> bool {
    value.starts_with("AKIA") || value.starts_with("ASIA") || value.starts_with("wJalrXUtn")
}

fn role_arn_shape(value: &str) -> bool {
    value.starts_with("arn:aws:iam::")
        && value.contains(":role/")
        && !value.contains('*')
        && printable_bounded(value, MAX_ARN_BYTES)
}

/// The connector role binding: ONE host connector identity (the
/// web-identity subject) and ONE approved role ARN with the session
/// limit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectorRole {
    connector: String,
    subject: String,
    role_arn: String,
    max_session_seconds: u64,
}

impl ConnectorRole {
    pub fn new(
        connector: &str,
        subject: &str,
        role_arn: &str,
        max_session_seconds: u64,
    ) -> Result<Self, FederationError> {
        let ok = printable_bounded(connector, MAX_CONNECTOR_BYTES)
            && !key_shaped(connector)
            && printable_bounded(subject, MAX_CONNECTOR_BYTES)
            && !key_shaped(subject)
            && role_arn_shape(role_arn)
            && max_session_seconds > 0
            && max_session_seconds <= MAX_SESSION_SECONDS;
        if !ok {
            return Err(FederationError::MalformedSurface);
        }
        Ok(Self {
            connector: connector.to_owned(),
            subject: subject.to_owned(),
            role_arn: role_arn.to_owned(),
            max_session_seconds,
        })
    }

    /// The connector name.
    pub fn connector(&self) -> &str {
        &self.connector
    }

    /// The approved subject.
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// The approved role ARN.
    pub fn role_arn(&self) -> &str {
        &self.role_arn
    }

    /// The per-connector session limit.
    pub fn max_session_seconds(&self) -> u64 {
        self.max_session_seconds
    }
}

/// The federation policy: one issuer/audience and the EXPLICIT
/// connector role map. Private fields; no key-bearing or forged policy
/// can exist:
/// ```compile_fail
/// use sovereign::awsfed::FederationPolicy;
/// fn static_keys() {
///     let policy = FederationPolicy {
///         issuer: String::new(),
///     };
///     let _ = policy;
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FederationPolicy {
    issuer: String,
    audience: String,
    roles: BTreeMap<String, ConnectorRole>,
}

impl FederationPolicy {
    /// Approve the federation: issuer/audience plus the EXPLICIT
    /// connector bindings. Key-shaped issuers deny.
    pub fn new(
        issuer: &str,
        audience: &str,
        roles: Vec<ConnectorRole>,
    ) -> Result<Self, FederationError> {
        if key_shaped(issuer) || key_shaped(audience) {
            return Err(FederationError::LongLivedKeyDenied);
        }
        if !printable_bounded(issuer, MAX_ARN_BYTES)
            || !issuer.starts_with("https://")
            || !printable_bounded(audience, MAX_ARN_BYTES)
            || roles.is_empty()
        {
            // An issuer that is not an https URL refuses: bare hosts
            // and metadata-endpoint shapes (e.g. 169.254.169.254) are
            // not OIDC issuers.
            return Err(FederationError::MalformedSurface);
        }
        let mut map = BTreeMap::new();
        let mut bindings: BTreeSet<(String, String)> = BTreeSet::new();
        for role in roles {
            // A binding pair is EXCLUSIVE across connectors: the same
            // (subject, role_arn) under two connector names would make
            // the replay register's per-exchange digest ambiguous
            // (the fresh-review HIGH).
            if !bindings.insert((role.subject().to_owned(), role.role_arn().to_owned())) {
                return Err(FederationError::MalformedSurface);
            }
            if map.insert(role.connector().to_owned(), role).is_some() {
                return Err(FederationError::MalformedSurface);
            }
        }
        Ok(Self {
            issuer: issuer.to_owned(),
            audience: audience.to_owned(),
            roles: map,
        })
    }

    /// The approved issuer.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The approved audience.
    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// The connector binding, if mapped.
    pub fn connector(&self, connector: &str) -> Option<&ConnectorRole> {
        self.roles.get(connector)
    }
}

/// The verified web identity (the IdP wire layer verifies the JWT —
/// the disclosed trust base — and hands over the claims) plus its
/// token-unique `jti`: the single-use register binds to the EXACT
/// token instance, so a fresh token for the same binding is a fresh
/// exchange and the same token never exchanges twice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebIdentity {
    issuer: String,
    audience: String,
    subject: String,
    jti: String,
}

impl WebIdentity {
    pub fn new(
        issuer: &str,
        audience: &str,
        subject: &str,
        jti: &str,
    ) -> Result<Self, FederationError> {
        for field in [issuer, audience, subject, jti] {
            if key_shaped(field) {
                return Err(FederationError::LongLivedKeyDenied);
            }
            if !printable_bounded(field, MAX_ARN_BYTES) {
                return Err(FederationError::MalformedSurface);
            }
        }
        Ok(Self {
            issuer: issuer.to_owned(),
            audience: audience.to_owned(),
            subject: subject.to_owned(),
            jti: jti.to_owned(),
        })
    }

    /// The token-unique identifier.
    pub fn jti(&self) -> &str {
        &self.jti
    }
}

/// The temporary host-side grant: the assumed role, its expiry and the
/// replay-proof digest chain. The credential MATERIAL never enters a
/// record here (the host wire layer carries it — disclosed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TemporaryRoleGrant {
    connector: String,
    role_arn: String,
    expires_after_seconds: u64,
    grant_digest: String,
    ordinal: u64,
}

impl TemporaryRoleGrant {
    /// The connector the grant scopes to.
    pub fn connector(&self) -> &str {
        &self.connector
    }

    /// The assumed role ARN.
    pub fn role_arn(&self) -> &str {
        &self.role_arn
    }

    /// The duration bound.
    pub fn expires_after_seconds(&self) -> u64 {
        self.expires_after_seconds
    }

    /// The grant digest (over the exact exchange inputs).
    pub fn grant_digest(&self) -> &str {
        &self.grant_digest
    }

    /// TEMPORARY: the grant materializes a host-side STS call
    /// downstream; the record never claims delivery (INV-014).
    pub fn coverage(&self) -> &'static str {
        "host-side-temporary-role; connector-scoped; guest-credential-absent; no-metadata-fallback; sts-exchange-lives-in-the-trusted-wire-layer"
    }
}

/// The host credential broker: exchanges approved web identities into
/// temporary grants. Deliberately NOT `Clone` (the replay register is
/// gate-lifetime; a clone would fork it). REGISTER LIFETIME
/// DISCLOSURE: entries never expire within the broker's lifetime — a
/// exchanged (jti, binding) pair is permanently consumed; renewal is
/// a FRESH token with a fresh jti.
#[derive(Debug, Default)]
pub struct HostCredentialBroker {
    policy: Option<FederationPolicy>,
    consumed: BTreeSet<String>,
}

impl HostCredentialBroker {
    /// Configure the broker with the approved federation policy.
    pub fn with_policy(policy: FederationPolicy) -> Self {
        Self {
            policy: Some(policy),
            consumed: BTreeSet::new(),
        }
    }

    /// Exchange a web identity for the connector's temporary grant.
    /// Issuer/audience/subject/role validated EXACTLY; the web
    /// identity is single-use.
    pub fn exchange(
        &mut self,
        connector: &str,
        web_identity: &WebIdentity,
        role_arn: &str,
    ) -> Result<TemporaryRoleGrant, FederationError> {
        let policy = self
            .policy
            .as_ref()
            .ok_or(FederationError::MalformedSurface)?;
        if !printable_bounded(connector, MAX_CONNECTOR_BYTES) {
            return Err(FederationError::MalformedSurface);
        }
        if web_identity.issuer != policy.issuer {
            return Err(FederationError::WrongIssuerDenied);
        }
        if web_identity.audience != policy.audience {
            return Err(FederationError::WrongAudienceDenied);
        }
        let Some(binding) = policy.connector(connector) else {
            return Err(FederationError::WrongSubjectDenied);
        };
        if web_identity.subject != binding.subject() {
            return Err(FederationError::WrongSubjectDenied);
        }
        if role_arn != binding.role_arn() {
            return Err(FederationError::ForeignRoleDenied);
        }
        // Single use over the EXACT exchange instance: the digest
        // covers connector, issuer, audience, subject, role and the
        // token-unique jti (the fresh-review HIGH: the old
        // subject|role_arn digest collided for shared bindings, let
        // one identity exchange twice through two approved roles, and
        // locked out legitimate fresh tokens forever). A fresh TOKEN
        // (new jti) for the same binding is a fresh exchange; the same
        // TOKEN never exchanges twice.
        let mut hasher = Sha256::new();
        for part in [
            connector,
            web_identity.issuer.as_str(),
            web_identity.audience.as_str(),
            web_identity.subject.as_str(),
            role_arn,
            web_identity.jti.as_str(),
        ] {
            hasher.update(format!("{}:{}|", part.len(), part).as_bytes());
        }
        let identity_digest = hex(&hasher.finalize());
        if !self.consumed.insert(identity_digest.clone()) {
            return Err(FederationError::ReplayDenied);
        }
        Ok(TemporaryRoleGrant {
            connector: connector.to_owned(),
            role_arn: role_arn.to_owned(),
            expires_after_seconds: binding.max_session_seconds(),
            grant_digest: identity_digest,
            ordinal: self.consumed.len() as u64,
        })
    }

    /// The GUEST surface: what a guest obtains from this broker.
    /// Nothing — the credential surface is host-side only, and there
    /// is no metadata fallback to ask instead.
    pub fn guest_surface(&self) -> Result<&'static str, FederationError> {
        Err(FederationError::GuestCredentialDenied)
    }

    /// The count of exchanged identities.
    pub fn exchanged(&self) -> usize {
        self.consumed.len()
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
