#![forbid(unsafe_code)]
//! Issue #357: workload policy-as-code generator — strict parse, derivation
//! and typed refusals.

use sovereign::policy_generator::{
    CONSOLE_CEILING, SECONDS_CEILING, SNIPPET_CEILING, SPEC_CEILING, SpecRefusal, generate_policy,
    parse_spec,
};

fn valid_spec() -> String {
    "{\"workload\":\"tiny-ml-serving\",\"bounds\":{\"max_snippet_bytes\":16384,\"max_seconds\":30,\"max_console_bytes\":262144}}".to_owned()
}

#[test]
fn valid_spec_derives_policy() {
    let spec = valid_spec();
    let policy = generate_policy(spec.as_bytes()).expect("expected derivation");
    assert_eq!(policy.workload, "tiny-ml-serving");
    assert_eq!(policy.max_snippet_bytes, 16384);
    assert_eq!(policy.max_seconds, 30);
    assert_eq!(policy.max_console_bytes, 262144);
    assert!(policy.source_digest.len() == 64);
    // Re-derive and confirm the provenance is stable.
    let rederived = generate_policy(spec.as_bytes()).unwrap();
    assert_eq!(policy.source_digest, rederived.source_digest);
}

#[test]
fn source_digest_changes_with_spec_bytes() {
    let first = generate_policy(valid_spec().as_bytes()).unwrap();
    let second = generate_policy("{\"workload\":\"tiny-ml-serving\",\"bounds\":{\"max_snippet_bytes\":16384,\"max_seconds\":31,\"max_console_bytes\":262144}}".as_bytes()).unwrap();
    assert_ne!(first.source_digest, second.source_digest);
}

#[test]
fn malformed_spec_refuses() {
    for body in [
        "not json",
        "{\"workload\":\"w\",\"bounds\":{\"max_snippet_bytes\":1",
        "[{}]",
        "\"x\"",
        "{\"workload\":\"w\",\"workload\":\"w\",\"bounds\":{\"max_snippet_bytes\":1,\"max_seconds\":1,\"max_console_bytes\":1}}",
    ] {
        assert_eq!(
            parse_spec(body.as_bytes()),
            Err(SpecRefusal::Malformed),
            "body: {body}"
        );
    }
}

#[test]
fn unknown_top_level_field_refuses() {
    let body = "{\"workload\":\"w\",\"extra\":\"x\",\"bounds\":{\"max_snippet_bytes\":1,\"max_seconds\":1,\"max_console_bytes\":1}}";
    assert_eq!(parse_spec(body.as_bytes()), Err(SpecRefusal::UnknownField));
}

#[test]
fn unknown_bounds_field_refuses() {
    let body = "{\"workload\":\"w\",\"bounds\":{\"max_snippet_bytes\":1,\"max_seconds\":1,\"max_console_bytes\":1,\"extra\":1}}";
    assert_eq!(parse_spec(body.as_bytes()), Err(SpecRefusal::UnknownField));
}

#[test]
fn missing_fields_refuse() {
    assert_eq!(
        parse_spec(
            b"{\"bounds\":{\"max_snippet_bytes\":1,\"max_seconds\":1,\"max_console_bytes\":1}}"
        ),
        Err(SpecRefusal::MissingField)
    );
    assert_eq!(
        parse_spec(b"{\"workload\":\"w\"}"),
        Err(SpecRefusal::MissingField)
    );
    assert_eq!(
        parse_spec(b"{\"workload\":\"w\",\"bounds\":{\"max_seconds\":1,\"max_console_bytes\":1}}"),
        Err(SpecRefusal::MissingField)
    );
}

#[test]
fn wrong_types_refuse() {
    assert_eq!(
        parse_spec(b"{\"workload\":42,\"bounds\":{\"max_snippet_bytes\":1,\"max_seconds\":1,\"max_console_bytes\":1}}"),
        Err(SpecRefusal::WrongType)
    );
    assert_eq!(
        parse_spec(b"{\"workload\":\"w\",\"bounds\":\"x\"}"),
        Err(SpecRefusal::WrongType)
    );
    assert_eq!(
        parse_spec(b"{\"workload\":\"w\",\"bounds\":{\"max_snippet_bytes\":\"x\",\"max_seconds\":1,\"max_console_bytes\":1}}"),
        Err(SpecRefusal::WrongType)
    );
    assert_eq!(
        parse_spec(b"{\"workload\":\"w\",\"bounds\":{\"max_snippet_bytes\":1,\"max_seconds\":1,\"max_console_bytes\":\"x\"}}"),
        Err(SpecRefusal::WrongType)
    );
}

#[test]
fn empty_workload_refuses() {
    let body = "{\"workload\":\"\",\"bounds\":{\"max_snippet_bytes\":1,\"max_seconds\":1,\"max_console_bytes\":1}}";
    assert_eq!(parse_spec(body.as_bytes()), Err(SpecRefusal::EmptyWorkload));
}

#[test]
fn out_of_range_bounds_refuse() {
    for body in [
        "{\"workload\":\"w\",\"bounds\":{\"max_snippet_bytes\":0,\"max_seconds\":1,\"max_console_bytes\":1}}",
        "{\"workload\":\"w\",\"bounds\":{\"max_snippet_bytes\":65537,\"max_seconds\":1,\"max_console_bytes\":1}}",
        "{\"workload\":\"w\",\"bounds\":{\"max_snippet_bytes\":1,\"max_seconds\":0,\"max_console_bytes\":1}}",
        "{\"workload\":\"w\",\"bounds\":{\"max_snippet_bytes\":1,\"max_seconds\":61,\"max_console_bytes\":1}}",
        "{\"workload\":\"w\",\"bounds\":{\"max_snippet_bytes\":1,\"max_seconds\":1,\"max_console_bytes\":0}}",
        "{\"workload\":\"w\",\"bounds\":{\"max_snippet_bytes\":1,\"max_seconds\":1,\"max_console_bytes\":1048577}}",
    ] {
        assert_eq!(
            parse_spec(body.as_bytes()),
            Err(SpecRefusal::OutOfRange),
            "body: {body}"
        );
    }
}

#[test]
fn oversized_body_refuses() {
    let mut body = "{\"workload\":\"w\",\"bounds\":{\"max_snippet_bytes\":1,\"max_seconds\":1,\"max_console_bytes\":1}}".to_owned();
    body.push_str(&"x".repeat((SPEC_CEILING + 1 - body.len() as u64) as usize));
    assert_eq!(parse_spec(body.as_bytes()), Err(SpecRefusal::BodyTooLarge));
}

#[test]
fn ceilings_are_bounded() {
    assert_eq!(SNIPPET_CEILING, 64 * 1024);
    assert_eq!(SECONDS_CEILING, 60);
    assert_eq!(CONSOLE_CEILING, 1024 * 1024);
    assert_eq!(SPEC_CEILING, 16 * 1024);
}

#[test]
fn refusal_classes_are_stable() {
    assert_eq!(SpecRefusal::BodyTooLarge.class(), "spec_too_large");
    assert_eq!(SpecRefusal::Malformed.class(), "malformed_spec");
    assert_eq!(SpecRefusal::UnknownField.class(), "unknown_field");
    assert_eq!(SpecRefusal::MissingField.class(), "missing_field");
    assert_eq!(SpecRefusal::WrongType.class(), "wrong_type");
    assert_eq!(SpecRefusal::OutOfRange.class(), "out_of_range");
    assert_eq!(SpecRefusal::EmptyWorkload.class(), "empty_workload");
}

#[test]
fn artifact_has_provenance_but_no_spec_echo() {
    // The derived policy carries the spec digest and the workload name —
    // never spec content like constraint values.
    let policy = generate_policy(valid_spec().as_bytes()).unwrap();
    assert_eq!(policy.workload, "tiny-ml-serving");
    assert_eq!(policy.max_seconds, 30);
    assert!(!policy.source_digest.contains("tiny-ml-serving"));
    assert!(!policy.source_digest.contains("16384"));
}
