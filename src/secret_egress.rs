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

/// The trimmed remainder after an ASCII prefix. The text is guest-controlled:
/// `get` refuses a split inside a multi-byte character instead of panicking.
fn strip_prefix_ignore_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| text[prefix.len()..].trim())
}

/// Free text needs more than a scheme word before a token: "token validation"
/// and "Basic Authentication" are prose. Generated tokens carry a digit or an
/// upper-case letter past the first character next to lower-case ones.
fn is_opaque_token(token: &str) -> bool {
    token.len() >= 12
        && token
            .chars()
            .all(|c| is_base64url_ish(c) || matches!(c, '+' | '/' | '.' | '~'))
        && (token.chars().any(|c| c.is_ascii_digit())
            || (token.chars().skip(1).any(|c| c.is_ascii_uppercase())
                && token.chars().any(|c| c.is_ascii_lowercase())))
}

fn is_separator(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '"' | '\''
                | '='
                | ':'
                | ','
                | ';'
                | '&'
                | '?'
                | '('
                | ')'
                | '['
                | ']'
                | '{'
                | '}'
                | '<'
                | '>'
        )
}

/// Scan every delimited token in free text, plus `<scheme> <token>` pairs.
fn scan_text(text: &str) -> Option<SecretClass> {
    let mut previous = "";
    for token in text.split(is_separator).filter(|token| !token.is_empty()) {
        if let Some(class) = scan_value(token) {
            return Some(class);
        }
        if is_opaque_token(token) {
            if previous.eq_ignore_ascii_case("bearer") || previous.eq_ignore_ascii_case("token") {
                return Some(SecretClass::Bearer);
            }
            if previous.eq_ignore_ascii_case("basic") {
                return Some(SecretClass::BasicAuth);
            }
        }
        previous = token;
    }
    None
}

/// A value plausibly carries credential material.
pub fn scan_value(value: &str) -> Option<SecretClass> {
    let trimmed = value.trim();
    // Bearer/Token prefix (`Authorization: Bearer <token>` shape).
    for prefix in ["bearer ", "token "] {
        if let Some(token) = strip_prefix_ignore_case(trimmed, prefix)
            && token.len() >= 8
            && token.chars().all(is_base64url_ish)
        {
            return Some(SecretClass::Bearer);
        }
    }
    // Basic-auth prefix (`Authorization: Basic <payload>` shape).
    if let Some(payload) = strip_prefix_ignore_case(trimmed, "basic ")
        && payload.len() >= 4
        && payload.chars().all(is_base64url_ish)
    {
        return Some(SecretClass::BasicAuth);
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
        if let Some(class) = scan_value(value).or_else(|| scan_text(value)) {
            return Some(class);
        }
    }
    None
}

/// Scan a caller-bounded body, returning the first finding — fail closed.
/// Invalid UTF-8 is replaced, not skipped: one stray byte must not exempt the
/// rest of the body from the scan.
pub fn scan_body(body: &[u8]) -> Option<SecretClass> {
    scan_text(&String::from_utf8_lossy(body))
}
