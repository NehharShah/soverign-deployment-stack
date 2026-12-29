#![forbid(unsafe_code)]
//! Workload policy-as-code generator (issue #357).
//!
//! Turns a bounded DECLARATIVE spec into a reviewable, least-privilege
//! sandbox resource envelope. This module owns only the derivation and
//! validation — it never launches a guest and never grants authority;
//! the hard sandbox envelope lives in the deployed service, and this
//! generator's output never exceeds it.
//!
//! Honest discipline:
//! - **No echo.** Refusals carry a class only — never a workload name,
//!   constraint value or spec text.
//! - **Fail closed.** Missing or over-ceiling constraints refuse; a
//!   spec that asks for more than the envelope is refused, never silently
//!   downgraded.
//! - **Bounded.** Strict JSON (unique keys, bounded depth), bounded body.

use sha2::{Digest, Sha256};

/// Hard envelope ceilings — a spec exceeding one refuses, it never narrows
/// silently.
pub const SNIPPET_CEILING: u64 = 64 * 1024;
pub const SECONDS_CEILING: u64 = 60;
pub const CONSOLE_CEILING: u64 = 1024 * 1024;
/// Hard cap on the spec body.
pub const SPEC_CEILING: u64 = 16 * 1024;

/// Why a spec was refused. Every class is fixed and never echoes content.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SpecRefusal {
    BodyTooLarge,
    Malformed,
    UnknownField,
    MissingField,
    WrongType,
    OutOfRange,
    EmptyWorkload,
}

impl SpecRefusal {
    pub fn class(&self) -> &'static str {
        match self {
            Self::BodyTooLarge => "spec_too_large",
            Self::Malformed => "malformed_spec",
            Self::UnknownField => "unknown_field",
            Self::MissingField => "missing_field",
            Self::WrongType => "wrong_type",
            Self::OutOfRange => "out_of_range",
            Self::EmptyWorkload => "empty_workload",
        }
    }
}

/// A parsed, validated workload spec (the developer-facing input).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkloadSpec {
    /// The declared workload name. Present in the artifact, never in a
    /// refusal.
    pub workload: String,
    pub max_snippet_bytes: u64,
    pub max_seconds: u64,
    pub max_console_bytes: u64,
}

/// The derived, reviewable artifact. Carries the provenance digest of the
/// spec it was derived from — nothing else.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DerivedPolicy {
    pub workload: String,
    pub max_snippet_bytes: u64,
    pub max_seconds: u64,
    pub max_console_bytes: u64,
    /// sha256 of the raw spec bytes the policy was derived from.
    pub source_digest: String,
}

fn bound(value: u64, ceiling: u64) -> Result<u64, SpecRefusal> {
    if value == 0 || value > ceiling {
        return Err(SpecRefusal::OutOfRange);
    }
    Ok(value)
}

/// Parse and validate a declarative spec. Every refusal is a fixed class;
/// the spec text is never echoed.
pub fn parse_spec(bytes: &[u8]) -> Result<WorkloadSpec, SpecRefusal> {
    if bytes.len() as u64 > SPEC_CEILING {
        return Err(SpecRefusal::BodyTooLarge);
    }
    let value = crate::strictjson::StrictParser::new(bytes)
        .parse_document()
        .map_err(|_| SpecRefusal::Malformed)?;
    let obj = value.object().ok_or(SpecRefusal::Malformed)?;
    for (key, _) in obj {
        if key != "workload" && key != "bounds" {
            return Err(SpecRefusal::UnknownField);
        }
    }
    let workload_field = obj
        .iter()
        .find(|(key, _)| key == "workload")
        .map(|(_, v)| v)
        .ok_or(SpecRefusal::MissingField)?;
    let Some(workload) = workload_field.string() else {
        return Err(SpecRefusal::WrongType);
    };
    if workload.is_empty() {
        return Err(SpecRefusal::EmptyWorkload);
    }

    let bounds_field = obj
        .iter()
        .find(|(key, _)| key == "bounds")
        .map(|(_, v)| v)
        .ok_or(SpecRefusal::MissingField)?;
    let bounds_obj = bounds_field.object().ok_or(SpecRefusal::WrongType)?;
    for (key, _) in bounds_obj {
        if key != "max_snippet_bytes" && key != "max_seconds" && key != "max_console_bytes" {
            return Err(SpecRefusal::UnknownField);
        }
    }

    let snippet_field = bounds_obj
        .iter()
        .find(|(key, _)| key == "max_snippet_bytes")
        .map(|(_, v)| v)
        .ok_or(SpecRefusal::MissingField)?;
    let Some(max_snippet_bytes) = snippet_field.unsigned() else {
        return Err(SpecRefusal::WrongType);
    };
    let seconds_field = bounds_obj
        .iter()
        .find(|(key, _)| key == "max_seconds")
        .map(|(_, v)| v)
        .ok_or(SpecRefusal::MissingField)?;
    let Some(max_seconds) = seconds_field.unsigned() else {
        return Err(SpecRefusal::WrongType);
    };
    let console_field = bounds_obj
        .iter()
        .find(|(key, _)| key == "max_console_bytes")
        .map(|(_, v)| v)
        .ok_or(SpecRefusal::MissingField)?;
    let Some(max_console_bytes) = console_field.unsigned() else {
        return Err(SpecRefusal::WrongType);
    };

    Ok(WorkloadSpec {
        workload: workload.to_owned(),
        max_snippet_bytes: bound(max_snippet_bytes, SNIPPET_CEILING)?,
        max_seconds: bound(max_seconds, SECONDS_CEILING)?,
        max_console_bytes: bound(max_console_bytes, CONSOLE_CEILING)?,
    })
}

/// Derive the reviewable policy from a parsed spec. Re-validates the bounds
/// against the envelope at derivation time (fail closed, twice).
pub fn derive_policy(spec: &WorkloadSpec, raw_spec: &[u8]) -> Result<DerivedPolicy, SpecRefusal> {
    Ok(DerivedPolicy {
        workload: spec.workload.clone(),
        max_snippet_bytes: bound(spec.max_snippet_bytes, SNIPPET_CEILING)?,
        max_seconds: bound(spec.max_seconds, SECONDS_CEILING)?,
        max_console_bytes: bound(spec.max_console_bytes, CONSOLE_CEILING)?,
        source_digest: hex_digest(raw_spec),
    })
}

/// One-shot: parse + derive.
pub fn generate_policy(bytes: &[u8]) -> Result<DerivedPolicy, SpecRefusal> {
    let spec = parse_spec(bytes)?;
    derive_policy(&spec, bytes)
}

fn hex_digest(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}
