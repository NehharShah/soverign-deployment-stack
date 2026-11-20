#![forbid(unsafe_code)]
//! Acceptance tests for issue #19: strict versioned deployment manifest.
//! Every rejection is fail-closed (INV-005): unknown features, duplicates and
//! implicit defaults are admission failures, never warnings or ignored input
//! (INV-011/012), and diagnostics never echo user values.

use sovereign::authority::{Constraint, ValidationError};
use sovereign::manifest::{MAX_BYTES, MAX_CAPABILITIES, MAX_DEPTH, Manifest, ManifestError};

/// The documented minimal fixture. This exact document and its semantics are
/// the contract recorded in docs/evidence/019.md.
const FIXTURE: &str = r#"{
    "version": 1,
    "workload": "payments",
    "capabilities": [
        {
            "name": "create-payment",
            "operation": "payment.create",
            "resource": {
                "namespace": "payments",
                "owner": "account-a",
                "name": "intents"
            },
            "constraints": [
                {"kind": "max_request_bytes", "limit": 64},
                {"kind": "max_response_bytes", "limit": 4096}
            ]
        }
    ]
}"#;

fn parse(text: &str) -> Result<Manifest, ManifestError> {
    Manifest::parse(text.as_bytes())
}

fn reject(text: &str) -> ManifestError {
    parse(text).expect_err("manifest was accepted")
}

#[test]
fn documented_minimal_fixture_parses_exactly() {
    let manifest = parse(FIXTURE).unwrap();
    assert_eq!(manifest.version(), 1);
    assert_eq!(manifest.workload().as_str(), "payments");
    assert_eq!(manifest.capabilities().len(), 1);
    let capability = &manifest.capabilities()[0];
    assert_eq!(capability.name(), "create-payment");
    assert_eq!(capability.operation().as_str(), "payment.create");
    assert_eq!(capability.resource().namespace(), "payments");
    assert_eq!(capability.resource().owner(), "account-a");
    assert_eq!(capability.resource().name(), "intents");
    // Constraints are canonicalised by kind; input order is irrelevant.
    assert_eq!(
        capability.constraints(),
        [
            Constraint::max_request_bytes(64).unwrap(),
            Constraint::max_response_bytes(4096).unwrap(),
        ]
    );
    // Parsing is deterministic: identical input yields identical manifests.
    assert_eq!(manifest, parse(FIXTURE).unwrap());
}

#[test]
fn only_supported_integer_versions_are_accepted() {
    for version in ["0", "2", "1.0", "-1"] {
        let text =
            format!("{{ \"version\": {version}, \"workload\": \"w\", \"capabilities\": [] }}");
        assert_eq!(
            reject(&text),
            ManifestError::UnsupportedVersion,
            "accepted version {version}"
        );
    }
    for version in ["\"1\"", "null", "true", "[]"] {
        let text =
            format!("{{ \"version\": {version}, \"workload\": \"w\", \"capabilities\": [] }}");
        assert_eq!(
            reject(&text),
            ManifestError::WrongType {
                field: "version",
                expected: "an integer"
            },
            "accepted version {version}"
        );
    }
    // A missing version is not defaulted to the newest or the oldest schema.
    assert_eq!(
        reject(r#"{ "workload": "w", "capabilities": [] }"#),
        ManifestError::MissingVersion
    );
}

#[test]
fn unknown_fields_are_rejections_not_ignores() {
    let cases = [
        (
            "manifest",
            r#"{ "version": 1, "workload": "w", "capabilities": [], "policy": "allow-all" }"#,
        ),
        (
            "capability",
            r#"{ "version": 1, "workload": "w", "capabilities": [ { "name": "a", "operation": "o", "resource": { "namespace": "n", "owner": "o", "name": "r" }, "constraints": [], "tls": true } ] }"#,
        ),
        (
            "resource",
            r#"{ "version": 1, "workload": "w", "capabilities": [ { "name": "a", "operation": "o", "resource": { "namespace": "n", "owner": "o", "name": "r", "prefix": "*" }, "constraints": [] } ] }"#,
        ),
        (
            "constraint",
            r#"{ "version": 1, "workload": "w", "capabilities": [ { "name": "a", "operation": "o", "resource": { "namespace": "n", "owner": "o", "name": "r" }, "constraints": [ { "kind": "max_request_bytes", "limit": 64, "scope": "any" } ] } ] }"#,
        ),
    ];
    for (object, text) in cases {
        assert_eq!(
            reject(text),
            ManifestError::UnknownField { object },
            "wrong rejection for {object}"
        );
    }
}

#[test]
fn unknown_constraint_kinds_are_admission_failures() {
    for kind in [
        "max_duration",
        "any",
        "MAX_REQUEST_BYTES",
        " max_request_bytes",
    ] {
        let text = format!(
            r#"{{ "version": 1, "workload": "w", "capabilities": [ {{ "name": "a", "operation": "o", "resource": {{ "namespace": "n", "owner": "o", "name": "r" }}, "constraints": [ {{ "kind": "{kind}", "limit": 64 }} ] }} ] }}"#
        );
        assert_eq!(
            reject(&text),
            ManifestError::UnknownField {
                object: "constraint.kind"
            },
            "accepted constraint kind {kind:?}"
        );
    }
}

#[test]
fn duplicate_keys_are_rejected_at_every_level() {
    let cases = [
        (
            "manifest",
            r#"{ "version": 1, "version": 1, "workload": "w", "capabilities": [] }"#,
        ),
        (
            "manifest",
            r#"{ "workload": "w", "workload": "w", "version": 1, "capabilities": [] }"#,
        ),
        (
            "resource",
            r#"{ "version": 1, "workload": "w", "capabilities": [ { "name": "a", "operation": "o", "resource": { "namespace": "n", "namespace": "n", "owner": "o", "name": "r" }, "constraints": [] } ] }"#,
        ),
        (
            "constraint",
            r#"{ "version": 1, "workload": "w", "capabilities": [ { "name": "a", "operation": "o", "resource": { "namespace": "n", "owner": "o", "name": "r" }, "constraints": [ { "kind": "max_request_bytes", "kind": "max_response_bytes", "limit": 64 } ] } ] }"#,
        ),
        (
            "capability",
            r#"{ "version": 1, "workload": "w", "capabilities": [ { "name": "a", "name": "b", "operation": "o", "resource": { "namespace": "n", "owner": "o", "name": "r" }, "constraints": [] } ] }"#,
        ),
    ];
    for (object, text) in cases {
        assert_eq!(
            reject(text),
            ManifestError::DuplicateKey { object },
            "wrong rejection for {object}"
        );
    }
    // Duplicate capability names are rejected without echoing the name.
    assert_eq!(
        reject(
            r#"{ "version": 1, "workload": "w", "capabilities": [
                { "name": "a", "operation": "o", "resource": { "namespace": "n", "owner": "o", "name": "r" }, "constraints": [] },
                { "name": "a", "operation": "o", "resource": { "namespace": "n", "owner": "o", "name": "r" }, "constraints": [] } ] }"#
        ),
        ManifestError::DuplicateField {
            field: "capability.name"
        }
    );
}

#[test]
fn duplicate_constraint_kinds_within_one_capability_are_rejected() {
    assert_eq!(
        reject(
            r#"{ "version": 1, "workload": "w", "capabilities": [ { "name": "a", "operation": "o",
                "resource": { "namespace": "n", "owner": "o", "name": "r" },
                "constraints": [
                    { "kind": "max_request_bytes", "limit": 64 },
                    { "kind": "max_request_bytes", "limit": 128 } ] } ] }"#
        ),
        ManifestError::Invalid(ValidationError::DuplicateConstraint {
            constraint: "max_request_bytes"
        })
    );
}

#[test]
fn missing_and_mistyped_fields_are_rejected() {
    let cases = [
        (
            ManifestError::MissingField {
                object: "manifest",
                field: "workload",
            },
            r#"{ "version": 1, "capabilities": [] }"#,
        ),
        (
            ManifestError::MissingField {
                object: "manifest",
                field: "capabilities",
            },
            r#"{ "version": 1, "workload": "w" }"#,
        ),
        (
            ManifestError::MissingField {
                object: "capability",
                field: "operation",
            },
            r#"{ "version": 1, "workload": "w", "capabilities": [ { "name": "a" } ] }"#,
        ),
        (
            ManifestError::MissingField {
                object: "capability",
                field: "constraints",
            },
            r#"{ "version": 1, "workload": "w", "capabilities": [ { "name": "a", "operation": "o", "resource": { "namespace": "n", "owner": "o", "name": "r" } } ] }"#,
        ),
        (
            ManifestError::MissingField {
                object: "resource",
                field: "owner",
            },
            r#"{ "version": 1, "workload": "w", "capabilities": [ { "name": "a", "operation": "o", "resource": { "namespace": "n", "name": "r" }, "constraints": [] } ] }"#,
        ),
        (
            ManifestError::MissingField {
                object: "constraint",
                field: "limit",
            },
            r#"{ "version": 1, "workload": "w", "capabilities": [ { "name": "a", "operation": "o", "resource": { "namespace": "n", "owner": "o", "name": "r" }, "constraints": [ { "kind": "max_request_bytes" } ] } ] }"#,
        ),
        (
            ManifestError::WrongType {
                field: "workload",
                expected: "a string",
            },
            r#"{ "version": 1, "workload": 7, "capabilities": [] }"#,
        ),
        (
            ManifestError::WrongType {
                field: "capabilities",
                expected: "a JSON array",
            },
            r#"{ "version": 1, "workload": "w", "capabilities": "none" }"#,
        ),
        (
            ManifestError::WrongType {
                field: "resource",
                expected: "a JSON object",
            },
            r#"{ "version": 1, "workload": "w", "capabilities": [ { "name": "a", "operation": "o", "resource": "payments/*", "constraints": [] } ] }"#,
        ),
        (
            ManifestError::WrongType {
                field: "constraint.limit",
                expected: "an unsigned integer",
            },
            r#"{ "version": 1, "workload": "w", "capabilities": [ { "name": "a", "operation": "o", "resource": { "namespace": "n", "owner": "o", "name": "r" }, "constraints": [ { "kind": "max_request_bytes", "limit": "64" } ] } ] }"#,
        ),
        (
            ManifestError::WrongType {
                field: "constraint.limit",
                expected: "an unsigned integer",
            },
            r#"{ "version": 1, "workload": "w", "capabilities": [ { "name": "a", "operation": "o", "resource": { "namespace": "n", "owner": "o", "name": "r" }, "constraints": [ { "kind": "max_request_bytes", "limit": 64.5 } ] } ] }"#,
        ),
        (
            ManifestError::WrongType {
                field: "constraint.limit",
                expected: "an unsigned integer",
            },
            r#"{ "version": 1, "workload": "w", "capabilities": [ { "name": "a", "operation": "o", "resource": { "namespace": "n", "owner": "o", "name": "r" }, "constraints": [ { "kind": "max_request_bytes", "limit": -64 } ] } ] }"#,
        ),
    ];
    for (expected, text) in cases {
        assert_eq!(reject(text), expected, "wrong rejection for {text}");
    }
}

#[test]
fn zero_limits_are_rejected_not_read_as_unlimited() {
    for kind in ["max_request_bytes", "max_response_bytes"] {
        let text = format!(
            r#"{{ "version": 1, "workload": "w", "capabilities": [ {{ "name": "a", "operation": "o",
                "resource": {{ "namespace": "n", "owner": "o", "name": "r" }},
                "constraints": [ {{ "kind": "{kind}", "limit": 0 }} ] }} ] }}"#
        );
        assert_eq!(
            reject(&text),
            ManifestError::Invalid(ValidationError::ZeroLimit {
                constraint: if kind == "max_request_bytes" {
                    "max_request_bytes"
                } else {
                    "max_response_bytes"
                }
            }),
            "accepted zero limit for {kind}"
        );
    }
}

#[test]
fn oversized_deep_and_numerous_inputs_are_rejected() {
    let padded = format!("{}\n  }}", " ".repeat(MAX_BYTES));
    assert_eq!(
        reject(&padded),
        ManifestError::TooLarge { limit: MAX_BYTES }
    );
    let mut deep = String::from(r#"{ "version": 1, "workload": "w", "capabilities": ["#);
    deep.push('[');
    for _ in 0..MAX_DEPTH + 2 {
        deep.push('[');
    }
    for _ in 0..MAX_DEPTH + 3 {
        deep.push(']');
    }
    deep.push_str("] }");
    assert_eq!(reject(&deep), ManifestError::TooDeep { limit: MAX_DEPTH });
    let mut numerous = String::from(r#"{ "version": 1, "workload": "w", "capabilities": ["#);
    let entries: Vec<String> = (0..=MAX_CAPABILITIES)
        .map(|index| {
            format!(
                r#" {{ "name": "c{index}", "operation": "o", "resource": {{ "namespace": "n", "owner": "o", "name": "r" }}, "constraints": [] }}"#
            )
        })
        .collect();
    numerous.push_str(&entries.join(","));
    numerous.push_str("] }");
    assert_eq!(
        reject(&numerous),
        ManifestError::TooManyCapabilities {
            limit: MAX_CAPABILITIES
        }
    );
}

#[test]
fn identifiers_follow_the_authority_rules_and_admit_no_wildcards() {
    for workload in ["", "*", "payments..prod", " leading", "trailing "] {
        let text = format!(r#"{{ "version": 1, "workload": "{workload}", "capabilities": [] }}"#);
        assert!(
            matches!(reject(&text), ManifestError::Invalid(_)),
            "accepted workload {workload:?}"
        );
    }
    let text = format!(
        r#"{{ "version": 1, "workload": "{}", "capabilities": [] }}"#,
        "a".repeat(129)
    );
    assert!(matches!(reject(&text), ManifestError::Invalid(_)));
    // The same rules hold for operations and every resource component.
    for (label, text) in [
        (
            "operation",
            r#"{ "version": 1, "workload": "w", "capabilities": [ { "name": "a", "operation": "*", "resource": { "namespace": "n", "owner": "o", "name": "r" }, "constraints": [] } ] }"#,
        ),
        (
            "resource.namespace",
            r#"{ "version": 1, "workload": "w", "capabilities": [ { "name": "a", "operation": "o", "resource": { "namespace": "..", "owner": "o", "name": "r" }, "constraints": [] } ] }"#,
        ),
        (
            "resource.owner",
            r#"{ "version": 1, "workload": "w", "capabilities": [ { "name": "a", "operation": "o", "resource": { "namespace": "n", "owner": "", "name": "r" }, "constraints": [] } ] }"#,
        ),
        (
            "resource.name",
            r#"{ "version": 1, "workload": "w", "capabilities": [ { "name": "a", "operation": "o", "resource": { "namespace": "n", "owner": "o", "name": "payments/*" }, "constraints": [] } ] }"#,
        ),
    ] {
        assert!(
            matches!(reject(text), ManifestError::Invalid(_)),
            "accepted {label}"
        );
    }
}

#[test]
fn malformed_documents_fail_closed() {
    for (label, text) in [
        ("empty", ""),
        ("non-object root", "[1, 2, 3]"),
        ("null root", "null"),
        ("bare number root", "1"),
    ] {
        assert!(
            matches!(
                reject(text),
                ManifestError::Malformed { .. } | ManifestError::WrongType { .. }
            ),
            "wrong rejection for {label}"
        );
    }
    // Truncated mid-value: exact Malformed with position diagnostics.
    assert!(matches!(
        reject(&FIXTURE[..FIXTURE.len() - 4]),
        ManifestError::Malformed { line: 1.., .. }
    ));
    // Invalid UTF-8 bytes fail before any parsing; no replacement characters.
    let mut bytes = FIXTURE.as_bytes().to_vec();
    bytes[FIXTURE.len() / 2] = 0xff;
    assert_eq!(Manifest::parse(&bytes), Err(ManifestError::Utf8));
}

#[test]
fn trailing_content_is_rejected_and_trailing_whitespace_is_inert() {
    // A complete valid document followed by non-whitespace content never
    // parses: the second value is not silently discarded.
    let trailing = format!("{FIXTURE} not-json");
    assert_eq!(
        reject(&trailing),
        ManifestError::Malformed {
            line: 19,
            column: 3
        }
    );
    let trailing_digit = format!("{FIXTURE} 42");
    assert_eq!(
        reject(&trailing_digit),
        ManifestError::Malformed {
            line: 19,
            column: 3
        }
    );
    // Trailing whitespace is semantically empty and stays accepted; it cannot
    // carry a second value. This is the documented contract, not an accident.
    let spaced = format!("{FIXTURE}\n  \n");
    assert!(parse(&spaced).is_ok());
}

#[test]
fn explicit_empty_lists_are_allowed_but_absence_is_not() {
    let empty_constraints = r#"{ "version": 1, "workload": "payments", "capabilities": [
        { "name": "a", "operation": "o", "resource": { "namespace": "n", "owner": "o", "name": "r" }, "constraints": [] } ] }"#;
    let manifest = parse(empty_constraints).unwrap();
    assert_eq!(manifest.capabilities().len(), 1);
    assert!(manifest.capabilities()[0].constraints().is_empty());

    assert_eq!(
        parse(r#"{ "version": 1, "workload": "w", "capabilities": [] }"#)
            .unwrap()
            .capabilities(),
        []
    );

    assert_eq!(
        reject(
            r#"{ "version": 1, "workload": "payments", "capabilities": [
                { "name": "a", "operation": "o", "resource": { "namespace": "n", "owner": "o", "name": "r" } } ] }"#
        ),
        ManifestError::MissingField {
            object: "capability",
            field: "constraints"
        }
    );
}

#[test]
fn diagnostics_never_echo_input_values() {
    let secret = "super-secret-workload-name-123";
    let text = format!(
        r#"{{ "version": 1, "workload": "{secret}", "backdoor": "{secret}", "capabilities": [] }}"#
    );
    let message = reject(&text).to_string();
    assert!(
        !message.contains(secret),
        "diagnostic leaked a value: {message}"
    );
    // The diagnostic names the schema object, not the offending key or value.
    assert!(
        message.contains("manifest"),
        "diagnostic lost context: {message}"
    );
}
