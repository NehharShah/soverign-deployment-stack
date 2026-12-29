#![forbid(unsafe_code)]
//! Violation alerting (issue #359).
//!
//! Emits a bounded violation alert over a real sink (a SIEM-compatible JSON
//! feed appended to a bounded file) and constructs the webhook POST — the
//! JSON feed is the fully functional, offline-testable sink; the webhook
//! request builder is a pure helper, and live delivery is left to the
//! operator (no HTTP client is added to this crate — the stack's
//! enforcement authority is the connector; this module is a side channel).
//!
//! Honest discipline:
//! - **No credential material.** The alert carries class, reason, principal
//!   and recorded_at only — never a token, key or payload value.
//! - **No echoing of untrusted input into structured output** — every field
//!   is bounded, printable-ASCII and control-free; over-limit values refuse.
//! - **Bounded.** Feed growth refuses past the cap instead of silently
//!   truncating a log.

use serde_json::json;

/// Hard bounds.
pub const MAX_CLASS_BYTES: usize = 128;
pub const MAX_REASON_BYTES: usize = 512;
pub const MAX_PRINCIPAL_BYTES: usize = 128;
pub const MAX_RECORDED_AT_BYTES: usize = 64;
/// Bounded growth of the JSON feed sink.
pub const DEFAULT_SINK_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_SINK_BYTES: u64 = DEFAULT_SINK_BYTES;

/// Why an alert was refused or why a sink failed. Fixed classes — never
/// carrying the input content.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AlerterError {
    /// A field is empty, over-bound or carries control bytes.
    InvalidAlert,
    /// The feed has reached its bound; growth is refused.
    SinkFull,
    /// I/O failure on the sink.
    Io,
    /// The webhook endpoint is not an HTTPS URL.
    InvalidEndpoint,
}

/// A bounded, printable violation alert. The timestamp is caller-supplied
/// (`recorded_at`, ISO 8601 UTC), exactly the evidence-record idiom.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ViolationAlert {
    class: String,
    reason: String,
    principal: String,
    recorded_at: String,
}

impl ViolationAlert {
    /// Bounded, control-free, non-empty construction. The `recorded_at`
    /// field is opaque (ISO 8601 UTC by convention) and is stored — never
    /// re-parsed — so no calendar dependency is required.
    pub fn new(
        class: impl AsRef<str>,
        reason: impl AsRef<str>,
        principal: impl AsRef<str>,
        recorded_at: impl AsRef<str>,
    ) -> Result<Self, AlerterError> {
        let class = class.as_ref();
        let reason = reason.as_ref();
        let principal = principal.as_ref();
        let recorded_at = recorded_at.as_ref();
        if class.is_empty()
            || reason.is_empty()
            || principal.is_empty()
            || recorded_at.is_empty()
            || class.len() > MAX_CLASS_BYTES
            || reason.len() > MAX_REASON_BYTES
            || principal.len() > MAX_PRINCIPAL_BYTES
            || recorded_at.len() > MAX_RECORDED_AT_BYTES
            || !printable(class)
            || !printable(reason)
            || !printable(principal)
            || !printable(recorded_at)
        {
            return Err(AlerterError::InvalidAlert);
        }
        Ok(Self {
            class: class.to_owned(),
            reason: reason.to_owned(),
            principal: principal.to_owned(),
            recorded_at: recorded_at.to_owned(),
        })
    }

    pub fn class(&self) -> &str {
        &self.class
    }
    pub fn reason(&self) -> &str {
        &self.reason
    }
    pub fn principal(&self) -> &str {
        &self.principal
    }
    pub fn recorded_at(&self) -> &str {
        &self.recorded_at
    }
}

fn printable(text: &str) -> bool {
    text.chars().all(|c| ('!'..='~').contains(&c) || c == ' ')
}

/// The single-line SIEM feed record. Bounded by construction — a fixed field
/// set. Kept allocation-light at call time.
pub fn alert_line(alert: &ViolationAlert) -> String {
    json!({
        "type": "policy_violation",
        "class": alert.class(),
        "reason": alert.reason(),
        "principal": alert.principal(),
        "recorded_at": alert.recorded_at(),
    })
    .to_string()
}

/// Append one alert record to a bounded JSON feed. The file grows by one
/// line per alert; when growth would exceed `max_bytes` the alert is
/// refused — never dropped silently, never truncated.
pub fn emit_to_file(
    path: &std::path::Path,
    alert: &ViolationAlert,
    max_bytes: u64,
) -> Result<(), AlerterError> {
    let line = alert_line(alert);
    let mut size = 0u64;
    if path.exists() {
        size = std::fs::metadata(path).map_err(|_| AlerterError::Io)?.len();
    }
    if size + line.len() as u64 + 1 > max_bytes {
        return Err(AlerterError::SinkFull);
    }
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|_| AlerterError::Io)?;
    file.write_all(line.as_bytes())
        .and_then(|_| file.write_all(b"\n"))
        .map_err(|_| AlerterError::Io)?;
    Ok(())
}

/// Build a minimal HTTP/1.1 POST for a webhook sink. The request is a
/// pure builder — the actual delivery is the operator's choice, and
/// nothing is sent from this crate.
pub fn webhook_request(endpoint: &str, alert: &ViolationAlert) -> Result<Vec<u8>, AlerterError> {
    if endpoint.len() > 512
        || endpoint.contains(' ')
        || endpoint.contains('\r')
        || endpoint.contains('\n')
    {
        return Err(AlerterError::InvalidEndpoint);
    }
    let Some(rest) = endpoint.strip_prefix("https://") else {
        return Err(AlerterError::InvalidEndpoint);
    };
    if rest.is_empty() {
        return Err(AlerterError::InvalidEndpoint);
    }
    let (host, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') {
        return Err(AlerterError::InvalidEndpoint);
    }
    let path = if path.is_empty() || path == "/" {
        "/"
    } else if path.starts_with('/') {
        path
    } else {
        return Err(AlerterError::InvalidEndpoint);
    };
    let body = alert_line(alert);
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    Ok(request.into_bytes())
}
