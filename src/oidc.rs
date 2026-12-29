#![forbid(unsafe_code)]
//! Generic OIDC human-operator authentication policy
//! (INV-001/003/005/006/007/010/011/012/013/014).
//!
//! Enterprises reuse existing identity providers while operational
//! access stays SEPARATE from policy-approval authority.
//!
//! - **Trust-base disclosure.** Cryptographic signature verification
//!   (JWKS/RSA over the ID token) is the identity provider's wire
//!   layer — this module consumes ALREADY-VERIFIED claims and enforces
//!   the ISSUER, AUDIENCE, NONCE and SESSION policy fail-closed. The
//!   verifier lives in the IdP integration, not here (INV-014).
//! - **Identity is host-policy derived.** The IdP is the one the
//!   operator's own policy approved; a guest-asserted identity has no
//!   surface (INV-010).
//! - **Replay denies.** A nonce authenticates at most once — a
//!   replayed ID token refuses (`ReplayDenied`) even within validity,
//!   and sequential calls with the same nonce deny.
//! - **Role mapping is explicit and finite.** Only roles NAMED in the
//!   policy map exist; an unmapped role claim denies
//!   (`UnknownRoleDenied`), and a policy that tries to map an approval-
//!   authority role refuses AT POLICY TIME (`ApprovalAuthorityDenied`)
//!   — operational roles never become policy approval authority
//!   (INV-006/011/012/013).
//! - **Honest sessions** (INV-014): sessions are DECLARED records
//!   naming the authenticated subject, role and validity.
//!
//! INV-015: no IdP vendor is named in code; Okta/Entra appear only in
//! the configuration documentation (docs/enterprise/oidc.md).

use std::collections::{BTreeMap, BTreeSet};

pub const MAX_ISSUER_BYTES: usize = 256;
pub const MAX_AUDIENCE_BYTES: usize = 128;
pub const MAX_ROLE_BYTES: usize = 64;
pub const MAX_SESSION_TICKS: u64 = 3600;
/// The operational role-vocabulary: EXACTLY these roles exist, each
/// mapping to bounded scope claims.
pub const OPERATIONAL_ROLES: [&str; 4] = ["viewer", "operator", "deployer", "auditor"];
/// Approval-shaped role markers: a role carrying ANY of these
/// substrings denies with the dedicated class (policy-approval
/// authority is never an operational role, INV-006).
pub const APPROVAL_ROLE_MARKERS: [&str; 2] = ["approv", "admin"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OidcError {
    /// The ID token's issuer is not the approved one.
    WrongIssuerDenied,
    /// The audience is not the approved one.
    WrongAudienceDenied,
    /// The nonce does not match the login request.
    NonceMismatchDenied,
    /// The nonce (or token) was already used: replay.
    ReplayDenied,
    /// The role claim is not in the explicit map.
    UnknownRoleDenied,
    /// The policy tried to map the policy-approval authority.
    ApprovalAuthorityDenied,
    /// A surface carried unusable content.
    MalformedSurface,
    /// The session passed its validity bound.
    SessionExpiredDenied,
}

impl std::fmt::Display for OidcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WrongIssuerDenied => {
                write!(
                    f,
                    "the ID token's issuer is not the approved identity provider"
                )
            }
            Self::WrongAudienceDenied => {
                write!(f, "the ID token's audience is not the approved one")
            }
            Self::NonceMismatchDenied => write!(f, "the nonce does not match this login request"),
            Self::ReplayDenied => write!(f, "this authentication was already used; replay denied"),
            Self::UnknownRoleDenied => {
                write!(f, "the role claim is not in the explicit operational map")
            }
            Self::ApprovalAuthorityDenied => write!(
                f,
                "an operational role can never carry policy-approval authority"
            ),
            Self::MalformedSurface => {
                write!(f, "the authentication surface carries unusable content")
            }
            Self::SessionExpiredDenied => write!(f, "the session passed its validity bound"),
        }
    }
}

impl std::error::Error for OidcError {}

fn printable_bounded(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

/// The EXPLICIT operational role map: role -> bounded scope claims.
/// Private fields; a policy carrying the approval-authority role
/// cannot exist:
/// ```compile_fail
/// use sovereign::oidc::RoleMap;
/// fn escalate() {
///     let map = RoleMap {
///         roles: Vec::new(),
///     };
///     let mapping = map.grant("policy-approver"); // no such surface
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleMap {
    roles: BTreeMap<String, Vec<String>>,
}

impl RoleMap {
    /// The role vocabulary is the EXPLICIT operational set; every role
    /// maps to bounded printable scope claims, and the policy-approval
    /// grant is structurally refuse-able at mint time.
    pub fn new(roles: Vec<(String, Vec<String>)>) -> Result<Self, OidcError> {
        let mut map = BTreeMap::new();
        for (role, scopes) in roles {
            if !printable_bounded(&role, MAX_ROLE_BYTES) {
                return Err(OidcError::MalformedSurface);
            }
            if approval_shaped_role(&role) {
                return Err(OidcError::ApprovalAuthorityDenied);
            }
            if !OPERATIONAL_ROLES.contains(&role.as_str()) {
                // Unmapped roles refuse at policy time, BEFORE any
                // authentication (the map is finite by construction).
                return Err(OidcError::UnknownRoleDenied);
            }
            let mut seen = BTreeSet::new();
            for scope in &scopes {
                if !printable_bounded(scope, MAX_ROLE_BYTES)
                    || scope.contains('*')
                    || scope.contains(':')
                    || !seen.insert(scope.clone())
                {
                    return Err(OidcError::MalformedSurface);
                }
            }
            map.insert(role, scopes);
        }
        Ok(Self { roles: map })
    }

    /// The granted operational scopes for a role, if mapped.
    pub fn scopes(&self, role: &str) -> Option<&Vec<String>> {
        self.roles.get(role)
    }
}

/// The approved identity-provider policy: EXACTLY one issuer and one
/// audience, plus the role map. Private fields; a forged or empty
/// policy cannot exist:
/// ```compile_fail
/// use sovereign::oidc::IdpPolicy;
/// fn forge() {
///     let policy = IdpPolicy {
///         issuer: String::new(),
///     };
///     let _ = policy;
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdpPolicy {
    issuer: String,
    audience: String,
    roles: RoleMap,
}

impl IdpPolicy {
    /// Approve an identity provider: bounded issuer URL, audience and
    /// the EXPLICIT role map.
    pub fn new(issuer: &str, audience: &str, roles: RoleMap) -> Result<Self, OidcError> {
        if !printable_bounded(issuer, MAX_ISSUER_BYTES) || !eligible_issuer_shape(issuer) {
            return Err(OidcError::MalformedSurface);
        }
        if !printable_bounded(audience, MAX_AUDIENCE_BYTES) {
            return Err(OidcError::MalformedSurface);
        }
        Ok(Self {
            issuer: issuer.to_owned(),
            audience: audience.to_owned(),
            roles,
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

    /// The explicit role map.
    pub fn roles(&self) -> &RoleMap {
        &self.roles
    }

    /// The canonical digest over the WHOLE identity policy (issuer,
    /// audience and every mapped role with its scopes, in BTreeMap
    /// order). Any configuration change - an issuer switch, an
    /// audience change, a role added, a scope changed - MOVES this
    /// digest, so an approval or an evidence record that binds it
    /// cannot silently outlive the configuration it was granted
    /// under (issue #291: identity/provider config changes are
    /// reflected in grant/evidence digests).
    pub fn digest(&self) -> String {
        use sha2::{Digest as _, Sha256};
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"issuer\x1f");
        bytes.extend_from_slice(self.issuer.as_bytes());
        bytes.push(0x1f);
        bytes.extend_from_slice(b"audience\x1f");
        bytes.extend_from_slice(self.audience.as_bytes());
        bytes.push(0x1f);
        for (role, scopes) in self.roles.roles.iter() {
            bytes.extend_from_slice(b"role\x1f");
            bytes.extend_from_slice(role.as_bytes());
            bytes.extend_from_slice(b"\x1escopes\x1e");
            for scope in scopes {
                bytes.extend_from_slice(scope.as_bytes());
                bytes.push(0x1e);
            }
            bytes.push(0x1f);
        }
        Sha256::digest(&bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }
}

/// The issuer must be an https URL shape (the IdP contract), not a
/// bare string or a wildcard.
fn eligible_issuer_shape(issuer: &str) -> bool {
    issuer.starts_with("https://") && !issuer.contains('*') && !issuer.contains(' ')
}

/// The claim surface (already cryptographically verified by the IdP
/// wire layer — the disclosed trust base).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdClaims {
    issuer: String,
    audience: String,
    subject: String,
    nonce: String,
    role: String,
}

impl IdClaims {
    pub fn new(
        issuer: &str,
        audience: &str,
        subject: &str,
        nonce: &str,
        role: &str,
    ) -> Result<Self, OidcError> {
        for field in [subject, nonce] {
            if !printable_bounded(field, MAX_AUDIENCE_BYTES) {
                return Err(OidcError::MalformedSurface);
            }
        }
        Ok(Self {
            issuer: issuer.to_owned(),
            audience: audience.to_owned(),
            subject: subject.to_owned(),
            nonce: nonce.to_owned(),
            role: role.to_owned(),
        })
    }

    /// The subject (bounded printable identity).
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// The asserted role (unverified until the gate).
    pub fn role(&self) -> &str {
        &self.role
    }

    /// The asserted nonce.
    pub fn nonce(&self) -> &str {
        &self.nonce
    }
}

/// The authenticated operator session: DECLARED with the mapped role
/// and scopes. Private fields; a session outside the gate cannot
/// exist:
/// ```compile_fail
/// use sovereign::oidc::OperatorSession;
/// fn forge() {
///     let session = OperatorSession {
///         subject: String::new(),
///     };
///     let _ = session;
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperatorSession {
    subject: String,
    role: String,
    scopes: Vec<String>,
    valid_until_tick: u64,
}

impl OperatorSession {
    /// The authenticated subject.
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// The granted operational role.
    pub fn role(&self) -> &str {
        &self.role
    }

    /// The mapped operational scopes.
    pub fn scopes(&self) -> &[String] {
        &self.scopes
    }

    /// The session's validity bound (inclusive tick).
    pub fn valid_until_tick(&self) -> u64 {
        self.valid_until_tick
    }

    /// Use the session at a tick: past the bound, denied.
    pub fn use_at(&self, now_tick: u64) -> Result<(), OidcError> {
        if now_tick > self.valid_until_tick {
            return Err(OidcError::SessionExpiredDenied);
        }
        Ok(())
    }

    /// Coverage label (INV-014).
    pub fn coverage(&self) -> &'static str {
        "operator-role-scoped; nonce-consumed; no-approval-authority-carryable; expiration-enforced"
    }
}

/// The authentication gate. Nonces are consumed at most once (the
/// replay register is per-nonce and survives within the gate's
/// lifetime).
/// Deliberately NOT `Clone` (the fresh-review LOW-1): the replay
/// register is gate-lifetime; a clone would fork the history and a
/// rebuild would erase it — the type does not offer either.
#[derive(Debug, Default)]
pub struct Authenticator {
    policy: Option<IdpPolicy>,
    consumed_nonces: BTreeSet<String>,
}

impl Authenticator {
    /// Start the gate with the approved policy.
    pub fn with_policy(policy: IdpPolicy) -> Self {
        Self {
            policy: Some(policy),
            consumed_nonces: BTreeSet::new(),
        }
    }

    /// Authenticate an ID-token claim surface: wrong issuer, wrong
    /// audience, nonce mismatch, role-unknown and replay all deny with
    /// the named classes BEFORE any session exists.
    pub fn authenticate(
        &mut self,
        claims: IdClaims,
        request_nonce: &str,
        now_tick: u64,
    ) -> Result<OperatorSession, OidcError> {
        let policy = self.policy.as_ref().ok_or(OidcError::MalformedSurface)?;
        if !printable_bounded(request_nonce, MAX_AUDIENCE_BYTES) {
            return Err(OidcError::MalformedSurface);
        }
        // Issuer and audience first (a wrong-platform token denies
        // before the nonce analysis can even discriminate).
        if claims.issuer != policy.issuer {
            return Err(OidcError::WrongIssuerDenied);
        }
        if claims.audience != policy.audience {
            return Err(OidcError::WrongAudienceDenied);
        }
        // Nonce binding: the login request owns the nonce.
        if claims.nonce != request_nonce {
            return Err(OidcError::NonceMismatchDenied);
        }
        // Approval-shaped role claims carry the dedicated class
        // before the vocabulary check.
        if approval_shaped_role(&claims.role) {
            return Err(OidcError::ApprovalAuthorityDenied);
        }
        // Explicit role mapping; anything else denies.
        let Some(scopes) = policy.roles().scopes(&claims.role) else {
            return Err(OidcError::UnknownRoleDenied);
        };
        // Replay: a nonce authenticates at most once, even within
        // validity. The nonce is consumed ONLY after role mapping
        // succeeded, so an attacker replaying a captured token cannot
        // strand the legitimate operator's login (the nonce survives
        // for its owner). REGISTER DISCLOSURE: the register is
        // gate-lifetime (unbounded within it) and CLONE FORKS it - the
        // authenticator is deliberately NOT Clone.
        if !self.consumed_nonces.insert(claims.nonce.clone()) {
            return Err(OidcError::ReplayDenied);
        }
        // The window EXPIRES FROM AUTHENTICATION TIME (the fresh-
        // review MEDIUM: a `.min(cap)` made every session born-expired
        // past the first 3600 process ticks — the record now describes
        // its own lifetime honestly).
        let valid_until = now_tick.saturating_add(MAX_SESSION_TICKS);
        Ok(OperatorSession {
            subject: claims.subject,
            role: claims.role,
            scopes: scopes.clone(),
            valid_until_tick: valid_until,
        })
    }

    /// The count of consumed nonces.
    pub fn consumed_nonces(&self) -> usize {
        self.consumed_nonces.len()
    }
}

/// The approval-shaped discriminator (the fresh-review MEDIUM-1: the
/// named class exists and fires before the general vocabulary check).
fn approval_shaped_role(role: &str) -> bool {
    let lowered = role.to_ascii_lowercase();
    APPROVAL_ROLE_MARKERS
        .iter()
        .any(|marker| lowered.contains(marker))
}
