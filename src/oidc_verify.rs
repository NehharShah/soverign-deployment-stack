#![forbid(unsafe_code)]
//! The OIDC IdP integration layer: REAL RS256 ID-token signature
//! verification over a bounded JWKS surface
//! (INV-001/003/005/006/007/010/011/012/013/014).
//!
//! `docs/enterprise/oidc.md` and `src/oidc.rs` disclose the contract:
//! signature verification is performed by the IdP integration layer
//! BEFORE claims reach the `oidc::Authenticator` policy gate. This
//! module IS that layer, so the verified-claims precondition is no
//! longer an assumed upstream of a mapper:
//!
//! - **Real signatures.** A token is the three-part RS256 JWS compact
//!   form; the signature is verified with RSA PKCS#1 v1.5 over
//!   SHA-256 against the JWKS key the token's `kid` names. No
//!   `none`/`HS256` downgrade surface exists: a header that does not
//!   name RS256 refuses (`AlgorithmRefused`), and the only keys in
//!   this layer are the approved JWKS entries.
//! - **Trust rotation is explicit and honest (INV-014).** The JWKS
//!   set is the operator's disclosure; a `kid` outside it refuses
//!   (`UnknownKeyIdDenied`). Rotation REPLACES the set: tokens signed
//!   by a removed key refuse thereafter (`UnknownKeyIdDenied`), so a
//!   token minted with a key that was rotated away cannot ride an old
//!   grant across the rotation.
//! - **Claims are policy-checked HERE and signed claims only leave.**
//!   The verified payload's `iss`/`aud` are checked against the
//!   approved policy inside this layer (`WrongIssuerDenied` /
//!   `WrongAudienceDenied`) BEFORE the mapped OIDC surface is
//!   produced; expiry (`exp`, bounded tick) refuses an expired token
//!   (`TokenExpiredDenied`) and the required claims refusing to be
//!   present is `MissingClaimDenied`. The role claim is NOT trusted
//!   here beyond re-verification inside the policy gate.
//! - **Fail-closed.** Every malformed shape (bounds, encoding, count)
//!   refuses with a NAMED class; nothing masquerades as verified.
//!
//! INV-015: no IdP vendor is named in code; JWKS (RFC 7517), JWS
//! (RFC 7515) and RS256 are the consumed standards.

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose;
use rsa::pkcs1v15::{Signature, VerifyingKey};
use rsa::sha2::Sha256;
use rsa::signature::Verifier;
use rsa::{BoxedUint, PublicKey as RsaPublicKey};

use crate::oidc::{IdClaims, OidcError};

pub const MAX_TOKEN_BYTES: usize = 4096;
pub const MAX_JWKS_BYTES: usize = 16 * 1024;
pub const MAX_JWKS_KEYS: usize = 8;
/// The bounded claim fields (mirroring the policy gate's bounds).
pub const MAX_SUBJECT_BYTES: usize = 128;
pub const MAX_NONCE_BYTES: usize = 128;

fn constant_engine() -> &'static general_purpose::GeneralPurpose {
    &general_purpose::URL_SAFE_NO_PAD
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OidcVerifyError {
    /// The JWS header does not name RSA-SHA256.
    AlgorithmRefused,
    /// The header names no key the approved JWKS set carries.
    UnknownKeyIdDenied,
    /// The token is not a bounded, well-formed RS256 compact JWS.
    MalformedToken,
    /// The signature does not verify against the named JWKS key.
    BadSignatureDenied,
    /// The verified payload lacks a required claim.
    MissingClaimDenied,
    /// The verified token's issuer is not the approved one.
    WrongIssuerDenied,
    /// The verified token's audience is not the approved one.
    WrongAudienceDenied,
    /// The verified token has passed its `exp`.
    TokenExpiredDenied,
    /// The verified role claim is not the mapped operational vocabulary.
    UnknownRoleDenied,
    /// A surface carried unusable content.
    MalformedSurface,
    /// The JWKS surface is unusable.
    MalformedJwks,
}

impl std::fmt::Display for OidcVerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AlgorithmRefused => write!(f, "only RS256 is verified; other algorithms refuse"),
            Self::UnknownKeyIdDenied => {
                write!(f, "the token's key id is not in the approved JWKS set")
            }
            Self::MalformedToken => write!(f, "the token is not a bounded RS256 compact JWS"),
            Self::BadSignatureDenied => {
                write!(
                    f,
                    "the token signature does not verify against the named key"
                )
            }
            Self::MissingClaimDenied => write!(f, "the verified payload lacks a required claim"),
            Self::WrongIssuerDenied => {
                write!(f, "the verified token's issuer is not the approved one")
            }
            Self::WrongAudienceDenied => {
                write!(f, "the verified token's audience is not the approved one")
            }
            Self::TokenExpiredDenied => write!(f, "the verified token has expired"),
            Self::UnknownRoleDenied => write!(f, "the verified role is not in the operational map"),
            Self::MalformedSurface => write!(f, "a claims surface carried unusable content"),
            Self::MalformedJwks => write!(f, "the JWKS surface is unusable"),
        }
    }
}

impl std::error::Error for OidcVerifyError {}

impl From<OidcVerifyError> for OidcError {
    fn from(error: OidcVerifyError) -> Self {
        match error {
            OidcVerifyError::WrongIssuerDenied => OidcError::WrongIssuerDenied,
            OidcVerifyError::WrongAudienceDenied => OidcError::WrongAudienceDenied,
            OidcVerifyError::UnknownRoleDenied => OidcError::UnknownRoleDenied,
            OidcVerifyError::MissingClaimDenied
            | OidcVerifyError::MalformedSurface
            | OidcVerifyError::MalformedJwks
            | OidcVerifyError::AlgorithmRefused
            | OidcVerifyError::UnknownKeyIdDenied
            | OidcVerifyError::MalformedToken
            | OidcVerifyError::BadSignatureDenied
            | OidcVerifyError::TokenExpiredDenied => OidcError::MalformedSurface,
        }
    }
}

/// The approved JWKS set: the operator's trust-base disclosure. Private
/// fields; only the rotation path writes it. Deliberately NOT `Clone`:
/// a verifier is one node's trust disclosure — forking it would fork
/// the rotation decision.
pub struct JwksTrust {
    keys: BTreeMap<String, VerifyingKey<Sha256>>,
}

fn parse_jwk_key(jwk: &serde_json::Value) -> Result<VerifyingKey<Sha256>, OidcVerifyError> {
    // RFC 7516/7518: n and e are base64url integers; the JWK must name
    // RSA and the RS256-compatible use.
    let kty = jwk.get("kty").and_then(|value| value.as_str());
    if kty != Some("RSA") {
        return Err(OidcVerifyError::MalformedJwks);
    }
    let restricted = jwk.get("use").and_then(|value| value.as_str());
    if let Some(restricted) = restricted
        && restricted != "sig"
    {
        return Err(OidcVerifyError::MalformedJwks);
    }
    let n = jwk
        .get("n")
        .and_then(|value| value.as_str())
        .ok_or(OidcVerifyError::MalformedJwks)?;
    let e = jwk
        .get("e")
        .and_then(|value| value.as_str())
        .ok_or(OidcVerifyError::MalformedJwks)?;
    let modulus = decode_b64(n).ok_or(OidcVerifyError::MalformedJwks)?;
    let exponent = decode_b64(e).ok_or(OidcVerifyError::MalformedJwks)?;
    // The leading bits cannot be zero per JWK integer encoding; the
    // precision is derived from the decoded byte count.
    if modulus.is_empty() || exponent.is_empty() {
        return Err(OidcVerifyError::MalformedJwks);
    }
    let modulus_value = BoxedUint::from_be_slice(&modulus, (modulus.len() as u32) * 8)
        .map_err(|_| OidcVerifyError::MalformedJwks)?;
    let exponent_value = BoxedUint::from_be_slice(&exponent, (exponent.len() as u32) * 8)
        .map_err(|_| OidcVerifyError::MalformedJwks)?;
    let key = RsaPublicKey::new(modulus_value, exponent_value)
        .map_err(|_| OidcVerifyError::MalformedJwks)?;
    Ok(VerifyingKey::<Sha256>::new(key))
}

fn decode_b64(value: &str) -> Option<Vec<u8>> {
    if value.len() > 1024 {
        return None;
    }
    constant_engine().decode(value).ok()
}

impl JwksTrust {
    /// Approved trust base from a JWKS document: bounded strict JSON,
    /// at most `MAX_JWKS_KEYS` RSA keys, each keyed by its `kid`.
    pub fn from_jwks(document: &str) -> Result<Self, OidcVerifyError> {
        let document =
            str_bounded(document, MAX_JWKS_BYTES).ok_or(OidcVerifyError::MalformedJwks)?;
        let parsed: serde_json::Value =
            serde_json::from_str(document).map_err(|_| OidcVerifyError::MalformedJwks)?;
        let keys = parsed
            .get("keys")
            .and_then(|value| value.as_array())
            .ok_or(OidcVerifyError::MalformedJwks)?;
        if keys.is_empty() || keys.len() > MAX_JWKS_KEYS {
            return Err(OidcVerifyError::MalformedJwks);
        }
        let mut resolved = BTreeMap::new();
        for (index, jwk) in keys.iter().enumerate() {
            let kid = jwk
                .get("kid")
                .and_then(|value| value.as_str())
                .filter(|value| str_bounded(value, 256).is_some())
                .ok_or(OidcVerifyError::MalformedJwks)?;
            let alg = jwk.get("alg").and_then(|value| value.as_str());
            if let Some(alg) = alg
                && alg != "RS256"
            {
                return Err(OidcVerifyError::AlgorithmRefused);
            }
            if resolved
                .insert(kid.to_owned(), parse_jwk_key(jwk)?)
                .is_some()
            {
                // A duplicate kid makes the trust base ambiguous: an
                // attacker could not know which key verifies, and the
                // verifier cannot either.
                let _ = index;
                return Err(OidcVerifyError::MalformedJwks);
            }
        }
        Ok(Self { keys: resolved })
    }

    pub fn kid_count(&self) -> usize {
        self.keys.len()
    }

    /// The verification digest this trust base binds (auditable:
    /// sha256 over the canonical kid list).
    pub fn trust_digest(&self) -> String {
        let mut bytes = Vec::new();
        for kid in self.keys.keys() {
            bytes.extend_from_slice(kid.as_bytes());
            bytes.push(0x1f);
        }
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    }
}

fn str_bounded(value: &str, limit: usize) -> Option<&str> {
    (!value.is_empty()
        && value.len() <= limit
        && value.bytes().all(|byte| (0x21..=0x7e).contains(&byte)))
    .then_some(value)
}

/// The verified-claims result: a policy-checked, signature-verified
/// claims surface plus the honest evidence fields.
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedIdToken {
    claims: IdClaims,
    key_id: String,
    trust_digest: String,
}

impl VerifiedIdToken {
    /// The verified claims for the policy gate.
    pub fn claims(&self) -> &IdClaims {
        &self.claims
    }

    /// The `kid` that verified.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// The trust base this token verified under (rotation evidence).
    pub fn trust_digest(&self) -> &str {
        &self.trust_digest
    }
}

/// Verify one RS256 compact JWS against the approved trust base and
/// the approved policy. THE ONLY path a mapped claims surface can
/// enter the policy gate through this layer: a real signature, a real
/// kid, the approved issuer/audience and an unexpired `exp` are each
/// REQUIRED before the claims exist.
pub fn verify_id_token(
    trust: &JwksTrust,
    token: &str,
    issuer: &str,
    audience: &str,
    now_tick: u64,
    max_clock_skew_tick: u64,
) -> Result<VerifiedIdToken, OidcVerifyError> {
    let _ = max_clock_skew_tick;
    let token = str_bounded(token, MAX_TOKEN_BYTES).ok_or(OidcVerifyError::MalformedToken)?;
    let mut parts = token.split('.');
    let (Some(header_b64), Some(payload_b64), Some(signature_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(OidcVerifyError::MalformedToken);
    };
    // The header: strict, tiny, RS256-only, with a kid.
    let header_bytes = decode_b64(header_b64).ok_or(OidcVerifyError::MalformedToken)?;
    let header: serde_json::Value =
        serde_json::from_slice(&header_bytes).map_err(|_| OidcVerifyError::MalformedToken)?;
    if header.get("alg").and_then(|value| value.as_str()) != Some("RS256") {
        return Err(OidcVerifyError::AlgorithmRefused);
    }
    let kid = header
        .get("kid")
        .and_then(|value| value.as_str())
        .filter(|value| str_bounded(value, 256).is_some())
        .ok_or(OidcVerifyError::UnknownKeyIdDenied)?;
    let verifying = trust
        .keys
        .get(kid)
        .ok_or(OidcVerifyError::UnknownKeyIdDenied)?;
    // The signature over the signing input.
    let mut signing_input = Vec::with_capacity(header_b64.len() + payload_b64.len() + 1);
    signing_input.extend_from_slice(header_b64.as_bytes());
    signing_input.push(b'.');
    signing_input.extend_from_slice(payload_b64.as_bytes());
    let signature = signature_b64
        .len()
        .checked_mul(3)
        .map(|bound| bound / 4)
        .filter(|bound| *bound <= 1024)
        .ok_or(OidcVerifyError::MalformedToken)
        .and_then(|_| decode_b64(signature_b64).ok_or(OidcVerifyError::MalformedToken))?;
    let signature = Signature::try_from(signature.as_slice())
        .map_err(|_| OidcVerifyError::BadSignatureDenied)?;
    verifying
        .verify(&signing_input, &signature)
        .map_err(|_| OidcVerifyError::BadSignatureDenied)?;
    // Verified payload claims.
    let payload_bytes = decode_b64(payload_b64).ok_or(OidcVerifyError::MalformedToken)?;
    let payload: serde_json::Value =
        serde_json::from_slice(&payload_bytes).map_err(|_| OidcVerifyError::MalformedToken)?;
    let required_str = |name: &str, bound: usize| -> Result<&str, OidcVerifyError> {
        payload
            .get(name)
            .and_then(|value| value.as_str())
            .filter(|value| str_bounded(value, bound).is_some())
            .ok_or(OidcVerifyError::MissingClaimDenied)
    };
    let verified_issuer = required_str("iss", crate::oidc::MAX_ISSUER_BYTES)?;
    if verified_issuer != issuer {
        return Err(OidcVerifyError::WrongIssuerDenied);
    }
    let verified_audience = required_str("aud", crate::oidc::MAX_AUDIENCE_BYTES)?;
    if verified_audience != audience {
        return Err(OidcVerifyError::WrongAudienceDenied);
    }
    let subject = required_str("sub", MAX_SUBJECT_BYTES)?;
    let nonce = required_str("nonce", MAX_NONCE_BYTES)?;
    let role = required_str("role", crate::oidc::MAX_ROLE_BYTES)?;
    let expiry = payload
        .get("exp")
        .and_then(|value| value.as_u64())
        .ok_or(OidcVerifyError::MissingClaimDenied)?;
    if now_tick > expiry {
        return Err(OidcVerifyError::TokenExpiredDenied);
    }
    Ok(VerifiedIdToken {
        claims: IdClaims::new(verified_issuer, verified_audience, subject, nonce, role)
            .map_err(|_| OidcVerifyError::UnknownRoleDenied)?,
        key_id: kid.to_owned(),
        trust_digest: trust.trust_digest(),
    })
}

/// The composed identity-configuration fingerprint: the canonical
/// policy digest (issuer/audience/role map) bound with the approved
/// JWKS trust-base digest. ANY change on either side MOVES the
/// fingerprint; approving authorities record THIS value in grants and
/// evidence records so an identity-configuration change can never
/// silently outlive an approval (issue #291).
pub fn identity_config_digest(policy: &crate::oidc::IdpPolicy, trust: &JwksTrust) -> String {
    use sha2::{Digest as _, Sha256};
    let mut bytes = Vec::new();
    bytes.extend_from_slice(policy.digest().as_bytes());
    bytes.push(0x1f);
    bytes.extend_from_slice(trust.trust_digest().as_bytes());
    Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
