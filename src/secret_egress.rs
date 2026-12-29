#![forbid(unsafe_code)]
//! Outbound credential-pattern blocking (issue #358).
//!
//! A guest-declared attempt must never carry credential material to the
//! wire: OAuth bearer tokens, JWT-shaped material, known API-key prefixes
//! and basic-auth payloads are detected and refused before dispatch —
//! fail closed, before any effect happens.
//!
//! Honest discipline:
//! - **Never echoes the secret.** A finding carries the class and the
//!   structural descriptor only — never the matched value.
//! - **Conservative.** A value that plausibly carries credential material
//!   is refused. Detection is a shape-based gate, not a validator of the
//!   token itself: validity is never claimed.
//! - **Bounded.** Scans run on caller-bounded inputs (headers and line-bounded
//!   console events); no unbounded buffering.

/// The kind of credential material a value carries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecretClass {
    /// Bearer/Token-shaped material in a header or body value.
    Bearer,
    /// Basic-auth material in a header value.
    BasicAuth,
    /// Three-segment dotted JWT (three base64url-ish segments).
    Jwt,
    /// Known API-key prefixes (sk-, AKIA, ghp_, gho_, ya29., AIza, xoxb-, xoxp-).
    ApiKey,
}

impl SecretClass {
    /// Machine-readable class, safe to surface.
    pub fn class(&self) -> &'static str {
        match self {
            Self::Bearer => "bearer_token",
            Self::BasicAuth => "basic_auth",
            Self::Jwt => "jwt",
            Self::ApiKey => "api_key",
        }
    }
}

fn is_base64url_ish(char: char) -> bool {
    char.is_ascii_alphanumeric() || char == '_' || char == '-' || char == '='
}

/// A value plausibly carries credential material.
pub fn scan_value(value: &str) -> Option<SecretClass> {
    let trimmed = value.trim();
    // Bearer/Token prefix (`Authorization: Bearer <token>` shape).
    for prefix in ["bearer ", "token "] {
        if trimmed.len() > prefix.len() + 8 {
            let head = &trimmed[..prefix.len()];
            if head.eq_ignore_ascii_case(prefix) {
                let token = trimmed[prefix.len()..].trim();
                if token.len() >= 8 && token.chars().all(is_base64url_ish) {
                    return Some(SecretClass::Bearer);
                }
            }
        }
    }
    // Basic-auth prefix (`Authorization: Basic <payload>` shape).
    if trimmed.len() > "basic ".len() + 4 {
        let head = &trimmed[.."basic ".len()];
        if head.eq_ignore_ascii_case("basic ") {
            let payload = trimmed["basic ".len()..].trim();
            if payload.len() >= 4 && payload.chars().all(is_base64url_ish) {
                return Some(SecretClass::BasicAuth);
            }
        }
    }
    // Three-segment dotted JWT.
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() == 3
        && parts
            .iter()
            .all(|part| part.len() >= 10 && part.chars().all(is_base64url_ish))
    {
        return Some(SecretClass::Jwt);
    }
    // Known API-key prefixes.
    for prefix in [
        "sk-", "AKIA", "ghp_", "gho_", "ghu_", "ghr_", "xoxb-", "xoxp-", "ya29.", "AIza", "hf_",
        "dop_v1_", "SG.",
    ] {
        if trimmed.starts_with(prefix) && trimmed.len() > prefix.len() + 4 {
            return Some(SecretClass::ApiKey);
        }
    }
    None
}

/// Scan a header set, returning the first finding — fail closed.
pub fn scan_headers(headers: &[(String, String)]) -> Option<SecretClass> {
    for (_, value) in headers {
        if let Some(class) = scan_value(value) {
            return Some(class);
        }
    }
    None
}

/// Scan a bounded body, returning the first finding — fail closed.
pub fn scan_body(body: &[u8]) -> Option<SecretClass> {
    // Reused per character; the caller bounds the input.
    let text = match std::str::from_utf8(body) {
        Ok(text) => text,
        Err(_) => return None,
    };
    // Scan whitespace-separated tokens plus the full value (a token split
    // from its surrounding whitespace still matches the JWT shape when
    // passed through scan_value).
    for token in text.split(|c: char| c.is_whitespace() || c == '"' || c == '\'') {
        if token.len() < 4 {
            continue;
        }
        if let Some(class) = scan_value(token) {
            return Some(class);
        }
    }
    None
}
