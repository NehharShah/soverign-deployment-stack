#![forbid(unsafe_code)]
//! HTTP-triggered sandbox service core — issue #355.
//!
//! The component this module owns is the *offline* half of the sandbox
//! execution service: a bounded HTTP request surface, a strict request
//! contract, a per-request policy gate, and NDJSON stream framing. The
//! process-spawning, jailer-launching and guest-monitoring half lives in
//! `scripts/kvm/sandbox_launch.py`, which is launched by the binary and
//! refuses honestly when the hardware prerequisites are absent. The two
//! halves meet over a bounded NDJSON event stream; nothing here talks to
//! Firecracker, and nothing here pretends the launch happened.
//!
//! Honest discipline:
//! - **No user input is echoed.** Refusals carry a fixed class and message
//!   and never a snippet, path or policy value.
//! - **Fail closed.** Malformed JSON, unknown fields, wrong types, missing
//!   fields, over-bound values and policy-range violations are typed
//!   refusals — never a silent downgrade.
//! - **Bounded.** Every field is bounded by a hard ceiling in addition to
//!   the per-request policy ceiling.
//! - **Localhost-only.** This module owns no listeners; `src/bin/sandboxd.rs`
//!   binds loopback only and the binary refuses any other listen address.

use crate::strictjson::{StrictParser, StrictValue};

/// Hard ceilings for the policy's limits. A request that asks for more is
/// refused outright, before any launch or resource is allocated.
pub const SNIPPET_CEILING: u64 = 64 * 1024;
pub const SECONDS_CEILING: u64 = 60;
pub const CONSOLE_CEILING: u64 = 1024 * 1024;
/// Hard cap on the total request body (snippet + policy + JSON overhead).
pub const BODY_CEILING: u64 = 192 * 1024;
/// Hard cap on the read head (request line and headers).
pub const HEAD_CEILING: u64 = 16384;

/// The per-request policy carried by a bounded request. All limits are
/// hard-bounded by ceilings above — a request can ask for *less*, never
/// more, and the policy is enforced before any launch is attempted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub max_snippet_bytes: u64,
    pub max_seconds: u64,
    pub max_console_bytes: u64,
}

/// A validated request: the snippet and the policy that governs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub snippet: String,
    pub policy: Policy,
}

/// Why a request was refused. Every variant carries a fixed, non-echoing
/// class and message; the class is the machine-readable contract, the
/// message is static text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    BodyTooLarge,
    MalformedJson,
    UnknownField,
    MissingField,
    WrongType,
    SnippetEmpty,
    SnippetTooLarge,
    PolicyOutOfRange,
    SnippetExceedsPolicy,
}

impl Refusal {
    /// Machine-readable class, safe to surface to callers. Never derived
    /// from user values.
    pub fn class(&self) -> &'static str {
        match self {
            Self::BodyTooLarge => "body_too_large",
            Self::MalformedJson => "malformed_json",
            Self::UnknownField => "unknown_field",
            Self::MissingField => "missing_field",
            Self::WrongType => "wrong_type",
            Self::SnippetEmpty => "snippet_empty",
            Self::SnippetTooLarge => "snippet_too_large",
            Self::PolicyOutOfRange => "policy_out_of_range",
            Self::SnippetExceedsPolicy => "snippet_exceeds_policy",
        }
    }

    /// HTTP status the refusal maps to. Size refusals return 413; schema
    /// and type refusals return 400; policy-evaluation refusals return 422.
    pub fn status(&self) -> u16 {
        match self {
            Self::BodyTooLarge | Self::SnippetTooLarge => 413,
            Self::MalformedJson | Self::UnknownField | Self::MissingField | Self::WrongType => 400,
            Self::SnippetEmpty | Self::PolicyOutOfRange | Self::SnippetExceedsPolicy => 422,
        }
    }

    /// Static message. Never carries a snippet, a path, a policy value or
    /// any other user-supplied content.
    pub fn message(&self) -> &'static str {
        match self {
            Self::BodyTooLarge => "request body exceeds the maximum accepted size",
            Self::MalformedJson => "request body is not a valid request document",
            Self::UnknownField => "request carries an unsupported field",
            Self::MissingField => "request is missing a required field",
            Self::WrongType => "field has an unsupported type",
            Self::SnippetEmpty => "snippet is empty",
            Self::SnippetTooLarge => "snippet exceeds the maximum accepted size",
            Self::PolicyOutOfRange => "policy value is outside the accepted range",
            Self::SnippetExceedsPolicy => "snippet exceeds the policy maximum",
        }
    }
}

fn policy_limit(
    obj: &[(String, StrictValue)],
    key: &'static str,
    max: u64,
) -> Result<u64, Refusal> {
    let value = obj
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
        .ok_or(Refusal::MissingField)?;
    let number = value.unsigned().ok_or(Refusal::WrongType)?;
    if number == 0 || number > max {
        return Err(Refusal::PolicyOutOfRange);
    }
    Ok(number)
}

/// Parse a bounded JSON request body into a validated Request. Fails closed:
/// every ambiguity, field-sorter violation or out-of-policy value is a
/// refusal, never a silently downgraded request.
pub fn parse_request(body: &[u8]) -> Result<Request, Refusal> {
    if body.len() as u64 > BODY_CEILING {
        return Err(Refusal::BodyTooLarge);
    }
    let value = StrictParser::new(body)
        .parse_document()
        .map_err(|_| Refusal::MalformedJson)?;
    let obj = value.object().ok_or(Refusal::MalformedJson)?;
    for (key, _) in obj {
        if key != "snippet" && key != "policy" {
            return Err(Refusal::UnknownField);
        }
    }

    let snippet_field = obj
        .iter()
        .find(|(key, _)| key == "snippet")
        .map(|(_, v)| v)
        .ok_or(Refusal::MissingField)?;
    if let Some(number) = snippet_field.unsigned() {
        // A numeric snippet is a wrong type with a plausible-looking shape;
        // refuse it as a schema error rather than echoing it.
        let _ = number;
        return Err(Refusal::WrongType);
    }
    let snippet = snippet_field.string().ok_or(Refusal::WrongType)?;
    if snippet.is_empty() {
        return Err(Refusal::SnippetEmpty);
    }
    if snippet.len() as u64 > SNIPPET_CEILING {
        return Err(Refusal::SnippetTooLarge);
    }

    let policy_field = obj
        .iter()
        .find(|(key, _)| key == "policy")
        .map(|(_, v)| v)
        .ok_or(Refusal::MissingField)?;
    let policy_obj = policy_field.object().ok_or(Refusal::WrongType)?;
    for (key, _) in policy_obj {
        if key != "max_snippet_bytes" && key != "max_seconds" && key != "max_console_bytes" {
            return Err(Refusal::UnknownField);
        }
    }
    let max_snippet_bytes = policy_limit(policy_obj, "max_snippet_bytes", SNIPPET_CEILING)?;
    let max_seconds = policy_limit(policy_obj, "max_seconds", SECONDS_CEILING)?;
    let max_console_bytes = policy_limit(policy_obj, "max_console_bytes", CONSOLE_CEILING)?;

    Ok(Request {
        snippet: snippet.to_owned(),
        policy: Policy {
            max_snippet_bytes,
            max_seconds,
            max_console_bytes,
        },
    })
}

/// Enforce the per-request policy against the request: the snippet must
/// fit within the policy's `max_snippet_bytes`. Called before any launch.
pub fn evaluate_request(request: &Request) -> Result<(), Refusal> {
    if request.snippet.len() as u64 > request.policy.max_snippet_bytes {
        return Err(Refusal::SnippetExceedsPolicy);
    }
    Ok(())
}

// ── HTTP request-head validation ──

/// A parsed and validated request head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Head {
    pub content_length: u64,
    pub expect_continue: bool,
    pub content_type: String,
}

/// Why a request head was refused. Fixed class/status/message; never echoed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadRefusal {
    pub class: &'static str,
    pub status: u16,
    pub message: &'static str,
}

fn head_refusal(class: &'static str, status: u16, message: &'static str) -> HeadRefusal {
    HeadRefusal {
        class,
        status,
        message,
    }
}

/// Parse and validate a bounded HTTP request head. Only `POST` to the
/// expected path on HTTP/1.1 with a content-type of `application/json` is
/// admitted; every other shape is refused with a fixed class. The expected
/// path is a parameter so the sandbox and inference lanes share the
/// framework without sharing the contract.
pub fn parse_head(bytes: &[u8], expected_path: &str) -> Result<Head, HeadRefusal> {
    if bytes.len() as u64 > HEAD_CEILING {
        return Err(head_refusal(
            "head_too_large",
            431,
            "request head exceeds the maximum accepted size",
        ));
    }
    let mut headers_buf = [httparse::EMPTY_HEADER; 16];
    let mut request = httparse::Request::new(&mut headers_buf);
    let status = match request.parse(bytes) {
        Ok(status) => status,
        Err(_) => {
            return Err(head_refusal(
                "malformed_head",
                400,
                "request could not be parsed",
            ));
        }
    };
    match status {
        httparse::Status::Complete(_) => {}
        httparse::Status::Partial => {
            return Err(head_refusal(
                "malformed_head",
                400,
                "request could not be parsed",
            ));
        }
    }
    if request.version != Some(1) {
        return Err(head_refusal(
            "unsupported_protocol",
            400,
            "only HTTP/1.1 is accepted",
        ));
    }
    if request.method != Some("POST") {
        return Err(head_refusal(
            "method_not_allowed",
            405,
            "only POST is accepted",
        ));
    }
    let path = request.path.unwrap_or("");
    if path != expected_path {
        return Err(head_refusal("not_found", 404, "unknown path"));
    }

    let mut content_length: Option<u64> = None;
    let mut content_type: Option<String> = None;
    let mut expect_continue = false;
    for header in request.headers.iter() {
        let name = header.name.to_ascii_lowercase();
        let value = std::str::from_utf8(header.value)
            .map_err(|_| head_refusal("bad_header", 400, "request carries an invalid header"))?;
        let value = value.trim();
        match name.as_str() {
            "content-length" => {
                if content_length.is_some() {
                    return Err(head_refusal(
                        "duplicate_header",
                        400,
                        "duplicate content-length header",
                    ));
                }
                let number: u64 = value.parse().map_err(|_| {
                    head_refusal("bad_content_length", 400, "content-length is not a number")
                })?;
                if number > BODY_CEILING {
                    return Err(head_refusal(
                        "body_too_large",
                        413,
                        "request body exceeds the maximum accepted size",
                    ));
                }
                content_length = Some(number);
            }
            "content-type" => {
                if content_type.is_some() {
                    return Err(head_refusal(
                        "duplicate_header",
                        400,
                        "duplicate content-type header",
                    ));
                }
                content_type = Some(value.to_ascii_lowercase());
            }
            "host" | "user-agent" | "accept" => {
                // Required, harmless HTTP/1.1 headers: the service never
                // routes on host, and the values carry no authority.
                let _ = value;
            }
            "connection" => {
                // Only "close" is admitted; the service always closes.
                let normalized = value.to_ascii_lowercase();
                if !normalized.is_empty() && normalized != "close" {
                    return Err(head_refusal(
                        "unsupported_connection",
                        400,
                        "unsupported connection semantics",
                    ));
                }
            }
            "expect" => {
                if value.eq_ignore_ascii_case("100-continue") {
                    expect_continue = true;
                } else {
                    return Err(head_refusal(
                        "unsupported_expect",
                        400,
                        "unsupported expect header",
                    ));
                }
            }
            _ => {
                return Err(head_refusal(
                    "unknown_header",
                    400,
                    "request carries an unsupported header",
                ));
            }
        }
    }

    let Some(content_length) = content_length else {
        return Err(head_refusal(
            "missing_content_length",
            411,
            "content-length is required",
        ));
    };
    let Some(content_type) = content_type else {
        return Err(head_refusal(
            "missing_content_type",
            415,
            "content-type is required",
        ));
    };
    if content_type != "application/json" {
        return Err(head_refusal(
            "unsupported_content_type",
            415,
            "content-type must be application/json",
        ));
    }
    Ok(Head {
        content_length,
        expect_continue,
        content_type,
    })
}

/// Build the JSON body for a refusal response: a stable shape that carries
/// only the fixed class and message — never a snippet, path or value.
pub fn refusal_body(class: &str, message: &str) -> Vec<u8> {
    serde_json::json!({
        "error": {
            "class": class,
            "message": message,
        }
    })
    .to_string()
    .into_bytes()
}

/// Render a fixed-status refusal response (HTTP/1.1, content-length bound).
pub fn refusal_response(status: u16, reason: &'static str, class: &str, message: &str) -> Vec<u8> {
    let body = refusal_body(class, message);
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut out = head.into_bytes();
    out.extend_from_slice(&body);
    out
}

/// The 200-response head for an accepted request: NDJSON stream, chunked,
/// always closed.
pub fn stream_response_head() -> Vec<u8> {
    b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec()
}

/// Serialize one streamed line as a chunk frame. Lines are already newline-free.
pub fn chunked_event(line: &str) -> Vec<u8> {
    let mut out = format!("{:X}\r\n", line.len()).into_bytes();
    out.extend_from_slice(line.as_bytes());
    out.extend_from_slice(b"\r\n");
    out
}

/// The chunked-stream terminator.
pub fn chunked_terminator() -> Vec<u8> {
    b"0\r\n\r\n".to_vec()
}

/// Validate the service listen address: loopback host and explicit port.
pub fn parse_listen_addr(raw: &str) -> Result<(String, u16), &'static str> {
    let Some((host, port)) = raw.rsplit_once(':') else {
        return Err("listen address must be host:port");
    };
    let host = host.trim();
    if host != "127.0.0.1" && host != "::1" {
        return Err("listen host must be loopback (127.0.0.1 or ::1)");
    }
    let port: u16 = port.parse().map_err(|_| "listen port is not a number")?;
    if port == 0 {
        return Err("listen port must be explicit and non-zero");
    }
    Ok((host.to_owned(), port))
}
