#![forbid(unsafe_code)]
//! HTTP-triggered inference service core — issue #365.
//!
//! The offline half of the inference execution service: a bounded HTTP
//! request surface for an inference-shaped prompt, a strict request
//! contract, a per-request policy gate, a custom egress-policy declaration
//! and stream framing. The process-spawning, jailer-launching and
//! guest-monitoring half lives in `scripts/kvm/sandbox_launch.py`, which
//! is launched by the binary and refuses honestly when the hardware
//! prerequisites are absent. The two halves meet over the same bounded
//! NDJSON event stream the sandbox lane uses; nothing here talks to
//! Firecracker, and nothing here pretends the launch happened.
//!
//! Honest discipline:
//! - **No user input is echoed.** Refusals carry a fixed class and message
//!   and never a prompt, path or policy value.
//! - **Fail closed.** Malformed JSON, unknown fields, wrong types, missing
//!   fields, over-bound values, out-of-policy prompts and malformed egress
//!   policies are typed refusals — never a silent downgrade.
//! - **Bounded.** Every field is bounded by a hard ceiling in addition to
//!   the per-request policy ceiling.
//! - **The egress policy is a declaration, not an enforcement claim.** The
//!   launch remains networkless by construction (no network devices in the
//!   jailed guest); the egress allowlist is validated strictly, carried in
//!   the per-run policy file, and re-validated by the launch helper, so a
//!   malformed policy refuses the launch rather than being silently
//!   dropped. It does NOT evidence a live model call: the live-inference
//!   limb (guest-to-model access) is out of scope for this change.
//! - **Localhost-only.** This module owns no listeners; `src/bin/inferend.rs`
//!   binds loopback only and the binary refuses any other listen address.

use crate::strictjson::{StrictParser, StrictValue};

/// Hard ceilings for the policy's limits. A request that asks for more is
/// refused outright, before any launch or resource is allocated.
pub const PROMPT_CEILING: u64 = 64 * 1024;
pub const SECONDS_CEILING: u64 = 60;
pub const OUTPUT_CEILING: u64 = 1024 * 1024;
/// Hard cap on the total request body (prompt + policy + JSON overhead).
pub const BODY_CEILING: u64 = 192 * 1024;
/// Hard cap on the read head (request line and headers).
pub const HEAD_CEILING: u64 = 16384;
/// Maximum number of allowlisted egress hosts. The allowlist is fully
/// bounded by this cap and the per-host length cap: at most 8 hosts of
/// at most 253 bytes each, no more.
pub const EGRESS_HOST_CEILING: usize = 8;
/// Maximum length of one allowlisted host.
pub const EGRESS_HOST_LENGTH_CEILING: usize = 253;

/// The per-request policy carried by a bounded request. All limits are
/// hard-bounded by ceilings above — a request can ask for *less*, never
/// more — and the egress policy is validated at parse time; the returned
/// policy is canonical (sorted, deduplicated) so audits are byte-stable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub max_prompt_bytes: u64,
    pub max_seconds: u64,
    pub max_output_bytes: u64,
    pub egress_hosts: Vec<String>,
}

/// A validated request: the prompt and the policy that governs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub prompt: String,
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
    PromptEmpty,
    PromptTooLarge,
    PolicyOutOfRange,
    EgressMalformed,
    PromptExceedsPolicy,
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
            Self::PromptEmpty => "prompt_empty",
            Self::PromptTooLarge => "prompt_too_large",
            Self::PolicyOutOfRange => "policy_out_of_range",
            Self::EgressMalformed => "egress_malformed",
            Self::PromptExceedsPolicy => "prompt_exceeds_policy",
        }
    }

    /// HTTP status the refusal maps to. Size refusals return 413; schema
    /// and type refusals return 400; policy-evaluation refusals return 422.
    pub fn status(&self) -> u16 {
        match self {
            Self::BodyTooLarge | Self::PromptTooLarge => 413,
            Self::MalformedJson | Self::UnknownField | Self::MissingField | Self::WrongType => 400,
            Self::PromptEmpty
            | Self::PolicyOutOfRange
            | Self::EgressMalformed
            | Self::PromptExceedsPolicy => 422,
        }
    }

    /// Static message. Never carries a prompt, a path, a policy value or
    /// any other user-supplied content.
    pub fn message(&self) -> &'static str {
        match self {
            Self::BodyTooLarge => "request body exceeds the maximum accepted size",
            Self::MalformedJson => "request body is not a valid request document",
            Self::UnknownField => "request carries an unsupported field",
            Self::MissingField => "request is missing a required field",
            Self::WrongType => "field has an unsupported type",
            Self::PromptEmpty => "prompt is empty",
            Self::PromptTooLarge => "prompt exceeds the maximum accepted size",
            Self::PolicyOutOfRange => "policy value is outside the accepted range",
            Self::EgressMalformed => "egress policy is malformed",
            Self::PromptExceedsPolicy => "prompt exceeds the policy maximum",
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

/// A bare hostname: labels of 1-63 chars, lowercase ASCII, no scheme,
/// path, port, userinfo, trailing dot or wildcard. Canonical form only.
pub fn valid_egress_host(host: &str) -> bool {
    if host.is_empty() || host.len() > EGRESS_HOST_LENGTH_CEILING || host.ends_with('.') {
        return false;
    }
    if host.contains(':') || host.contains('/') || host.contains('@') || host.contains('*') {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.is_empty() || labels.len() > 63 {
        return false;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        for c in label.chars() {
            if !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') {
                return false;
            }
        }
    }
    true
}

/// Canonicalize an egress allowlist: validated, deduplicated and sorted so
/// audits are byte-stable. The size caps are measured on the canonical
/// set, so repeated identical entries cannot smuggle in a bloated policy.
pub fn canonicalize_egress_hosts(hosts: Vec<String>) -> Result<Vec<String>, Refusal> {
    let mut list: Vec<String> = Vec::with_capacity(hosts.len());
    for host in hosts {
        if !valid_egress_host(&host) {
            return Err(Refusal::EgressMalformed);
        }
        list.push(host);
    }
    list.sort();
    list.dedup();
    if list.len() > EGRESS_HOST_CEILING {
        return Err(Refusal::EgressMalformed);
    }
    Ok(list)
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
        if key != "prompt" && key != "policy" {
            return Err(Refusal::UnknownField);
        }
    }

    let prompt_field = obj
        .iter()
        .find(|(key, _)| key == "prompt")
        .map(|(_, v)| v)
        .ok_or(Refusal::MissingField)?;
    if let Some(number) = prompt_field.unsigned() {
        // A numeric prompt is a wrong type with a plausible-looking shape;
        // refuse it as a schema error rather than echoing it.
        let _ = number;
        return Err(Refusal::WrongType);
    }
    let prompt = prompt_field.string().ok_or(Refusal::WrongType)?;
    if prompt.is_empty() {
        return Err(Refusal::PromptEmpty);
    }
    if prompt.len() as u64 > PROMPT_CEILING {
        return Err(Refusal::PromptTooLarge);
    }

    let policy_field = obj
        .iter()
        .find(|(key, _)| key == "policy")
        .map(|(_, v)| v)
        .ok_or(Refusal::MissingField)?;
    let policy_obj = policy_field.object().ok_or(Refusal::WrongType)?;
    for (key, _) in policy_obj {
        if key != "max_prompt_bytes"
            && key != "max_seconds"
            && key != "max_output_bytes"
            && key != "egress_hosts"
        {
            return Err(Refusal::UnknownField);
        }
    }
    let max_prompt_bytes = policy_limit(policy_obj, "max_prompt_bytes", PROMPT_CEILING)?;
    let max_seconds = policy_limit(policy_obj, "max_seconds", SECONDS_CEILING)?;
    let max_output_bytes = policy_limit(policy_obj, "max_output_bytes", OUTPUT_CEILING)?;

    let egress_field = policy_obj
        .iter()
        .find(|(key, _)| key == "egress_hosts")
        .map(|(_, v)| v)
        .ok_or(Refusal::MissingField)?;
    let egress_array = egress_field.array().ok_or(Refusal::WrongType)?;
    let mut egress_hosts: Vec<String> = Vec::with_capacity(egress_array.len());
    for host in egress_array {
        let Some(host_str) = host.string() else {
            return Err(Refusal::WrongType);
        };
        egress_hosts.push(host_str.to_owned());
    }
    let egress_hosts = canonicalize_egress_hosts(egress_hosts)?;

    Ok(Request {
        prompt: prompt.to_owned(),
        policy: Policy {
            max_prompt_bytes,
            max_seconds,
            max_output_bytes,
            egress_hosts,
        },
    })
}

/// Enforce the per-request policy against the request: the prompt must
/// fit within the policy's `max_prompt_bytes`. Called before any launch.
pub fn evaluate_request(request: &Request) -> Result<(), Refusal> {
    if request.prompt.len() as u64 > request.policy.max_prompt_bytes {
        return Err(Refusal::PromptExceedsPolicy);
    }
    Ok(())
}

// ── Shared HTTP-head validation (the sandbox lane framework) ──

/// Re-export the sandbox lane's validated head, targeted at this lane's
/// endpoint. The contract is identical; only the expected path differs.
pub fn parse_head(bytes: &[u8]) -> Result<crate::sandbox::Head, crate::sandbox::HeadRefusal> {
    crate::sandbox::parse_head(bytes, "/v1/infer")
}

// ── Shared framing and listener validation (the sandbox lane framework) ──

pub use crate::sandbox::{
    chunked_event, chunked_terminator, parse_listen_addr, refusal_body, refusal_response,
    stream_response_head,
};
