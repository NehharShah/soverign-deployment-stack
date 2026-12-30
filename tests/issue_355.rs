#![forbid(unsafe_code)]
//! Issue #355: the HTTP-triggered sandbox service core — strict request
//! parsing, policy gate, head validation, refusal framing, listen-address
//! validation. The hardware limb (the actual jailer launch) stays behind
//! SOVEREIGN_KVM_TEST_HOST=1 + root + /dev/kvm and is never exercised here;
//! every offline function is exercised.

use sovereign::sandbox::{self, Policy, Refusal, Request};

fn valid_request_body() -> String {
    "{\"snippet\":\"echo hello\",\"policy\":{\"max_snippet_bytes\":4096,\"max_seconds\":10,\"max_console_bytes\":262144}}"
        .to_owned()
}

fn valid_request() -> Request {
    sandbox::parse_request(valid_request_body().as_bytes()).unwrap()
}

// ── Request parsing ───────────────────────────────────────────────

#[test]
fn valid_request_parses() {
    let request = valid_request();
    assert_eq!(request.snippet, "echo hello");
    assert_eq!(
        request.policy,
        Policy {
            max_snippet_bytes: 4096,
            max_seconds: 10,
            max_console_bytes: 262144,
        }
    );
    assert!(sandbox::evaluate_request(&request).is_ok());
}

#[test]
fn malformed_json_refuses() {
    for body in [
        "not json",
        "{\"snippet\": \"echo\"",
        "{\"snippet\":\"echo\",\"snippet\":\"echo\",\"policy\":{\"max_snippet_bytes\":1,\"max_seconds\":1,\"max_console_bytes\":1}}",
        "{\"snippet\":\"echo\",\"policy\":{\"max_seconds\":1,\"max_console_bytes\":1,\"max_seconds\":2}}",
        "[{}]",
        "\"not-an-object\"",
    ] {
        assert_eq!(
            sandbox::parse_request(body.as_bytes()),
            Err(Refusal::MalformedJson),
            "body: {body}"
        );
    }
}

#[test]
fn unknown_top_level_field_refuses() {
    let body = "{\"snippet\":\"echo\",\"policy\":{\"max_snippet_bytes\":1,\"max_seconds\":1,\"max_console_bytes\":1},\"extra\":\"x\"}";
    assert_eq!(
        sandbox::parse_request(body.as_bytes()),
        Err(Refusal::UnknownField)
    );
}

#[test]
fn unknown_policy_field_refuses() {
    let body = "{\"snippet\":\"echo\",\"policy\":{\"max_snippet_bytes\":1,\"max_seconds\":1,\"max_console_bytes\":1,\"allow_network\":1}}";
    assert_eq!(
        sandbox::parse_request(body.as_bytes()),
        Err(Refusal::UnknownField)
    );
}

#[test]
fn missing_fields_refuse() {
    assert_eq!(
        sandbox::parse_request(
            b"{\"policy\":{\"max_snippet_bytes\":1,\"max_seconds\":1,\"max_console_bytes\":1}}"
        ),
        Err(Refusal::MissingField)
    );
    assert_eq!(
        sandbox::parse_request(b"{\"snippet\":\"echo\"}"),
        Err(Refusal::MissingField)
    );
    assert_eq!(
        sandbox::parse_request(
            b"{\"snippet\":\"echo\",\"policy\":{\"max_seconds\":1,\"max_console_bytes\":1}}"
        ),
        Err(Refusal::MissingField)
    );
}

#[test]
fn wrong_types_refuse() {
    let cases = [
        (
            "{\"snippet\":42,\"policy\":{\"max_snippet_bytes\":1,\"max_seconds\":1,\"max_console_bytes\":1}}",
            Refusal::WrongType,
        ),
        (
            "{\"snippet\":\"echo\",\"policy\":\"x\"}",
            Refusal::WrongType,
        ),
        (
            "{\"snippet\":\"echo\",\"policy\":{\"max_snippet_bytes\":\"x\",\"max_seconds\":1,\"max_console_bytes\":1}}",
            Refusal::WrongType,
        ),
        (
            "{\"snippet\":\"echo\",\"policy\":{\"max_snippet_bytes\":1,\"max_seconds\":\"x\",\"max_console_bytes\":1}}",
            Refusal::WrongType,
        ),
        (
            "{\"snippet\":\"echo\",\"policy\":{\"max_snippet_bytes\":1,\"max_seconds\":1,\"max_console_bytes\":\"x\"}}",
            Refusal::WrongType,
        ),
    ];
    for (body, refusal) in cases {
        assert_eq!(
            sandbox::parse_request(body.as_bytes()),
            Err(refusal),
            "body: {body}"
        );
    }
}

#[test]
fn empty_snippet_refuses() {
    let body = "{\"snippet\":\"\",\"policy\":{\"max_snippet_bytes\":1,\"max_seconds\":1,\"max_console_bytes\":1}}";
    assert_eq!(
        sandbox::parse_request(body.as_bytes()),
        Err(Refusal::SnippetEmpty)
    );
}

#[test]
fn oversized_snippet_refuses() {
    let snippet = "x".repeat(64 * 1024 + 1);
    let body = format!(
        "{{\"snippet\":\"{}\",\"policy\":{{\"max_snippet_bytes\":65536,\"max_seconds\":1,\"max_console_bytes\":1}}}}",
        snippet
    );
    assert_eq!(
        sandbox::parse_request(body.as_bytes()),
        Err(Refusal::SnippetTooLarge)
    );
}

#[test]
fn oversized_body_refuses() {
    let snippet = "x".repeat(256 * 1024);
    let body = format!(
        "{{\"snippet\":\"{}\",\"policy\":{{\"max_snippet_bytes\":1,\"max_seconds\":1,\"max_console_bytes\":1}}}}",
        snippet
    );
    assert_eq!(
        sandbox::parse_request(body.as_bytes()),
        Err(Refusal::BodyTooLarge)
    );
}

#[test]
fn policy_out_of_range_refuses() {
    let cases = [
        "{\"snippet\":\"echo\",\"policy\":{\"max_snippet_bytes\":0,\"max_seconds\":1,\"max_console_bytes\":1}}",
        "{\"snippet\":\"echo\",\"policy\":{\"max_snippet_bytes\":65537,\"max_seconds\":1,\"max_console_bytes\":1}}",
        "{\"snippet\":\"echo\",\"policy\":{\"max_snippet_bytes\":1,\"max_seconds\":0,\"max_console_bytes\":1}}",
        "{\"snippet\":\"echo\",\"policy\":{\"max_snippet_bytes\":1,\"max_seconds\":61,\"max_console_bytes\":1}}",
        "{\"snippet\":\"echo\",\"policy\":{\"max_snippet_bytes\":1,\"max_seconds\":1,\"max_console_bytes\":0}}",
        "{\"snippet\":\"echo\",\"policy\":{\"max_snippet_bytes\":1,\"max_seconds\":1,\"max_console_bytes\":1048577}}",
    ];
    for body in cases {
        assert_eq!(
            sandbox::parse_request(body.as_bytes()),
            Err(Refusal::PolicyOutOfRange),
            "body: {body}"
        );
    }
}

#[test]
fn snippet_exceeding_policy_refuses() {
    let body = "{\"snippet\":\"echo hello world\",\"policy\":{\"max_snippet_bytes\":4,\"max_seconds\":1,\"max_console_bytes\":1}}";
    let request = sandbox::parse_request(body.as_bytes()).unwrap();
    assert_eq!(
        sandbox::evaluate_request(&request),
        Err(Refusal::SnippetExceedsPolicy)
    );
}

#[test]
fn refusal_classes_and_statuses_are_stable() {
    assert_eq!(Refusal::BodyTooLarge.class(), "body_too_large");
    assert_eq!(Refusal::BodyTooLarge.status(), 413);
    assert_eq!(Refusal::MalformedJson.status(), 400);
    assert_eq!(Refusal::UnknownField.status(), 400);
    assert_eq!(Refusal::MissingField.status(), 400);
    assert_eq!(Refusal::WrongType.status(), 400);
    assert_eq!(Refusal::SnippetEmpty.status(), 422);
    assert_eq!(Refusal::SnippetTooLarge.status(), 413);
    assert_eq!(Refusal::PolicyOutOfRange.status(), 422);
    assert_eq!(Refusal::SnippetExceedsPolicy.status(), 422);
}

// ── Head parsing ──────────────────────────────────────────────────

fn head_of(line: &str, headers: &str) -> Vec<u8> {
    format!("{}\r\n{}\r\n", line, headers).into_bytes()
}

#[test]
fn head_parses_valid_post_request() {
    // Host header is not in the allowlist — the validator must refuse
    // anything not in the contract. The test uses only contract headers.
    let bytes = head_of(
        "POST /v1/run HTTP/1.1",
        "Content-Type: application/json\r\nContent-Length: 10\r\n",
    );
    let head = sandbox::parse_head(&bytes, "/v1/run").unwrap();
    assert_eq!(head.content_length, 10);
    assert_eq!(head.content_type, "application/json");
    assert!(!head.expect_continue);
}

#[test]
fn head_refuses_wrong_method() {
    let bytes = head_of(
        "GET /v1/run HTTP/1.1",
        "Content-Type: application/json\r\nContent-Length: 10\r\n",
    );
    assert_eq!(
        sandbox::parse_head(&bytes, "/v1/run").unwrap_err().status,
        405
    );
}

#[test]
fn head_refuses_wrong_path() {
    let bytes = head_of(
        "POST /v2/run HTTP/1.1",
        "Content-Type: application/json\r\nContent-Length: 10\r\n",
    );
    assert_eq!(
        sandbox::parse_head(&bytes, "/v1/run").unwrap_err().status,
        404
    );
}

#[test]
fn head_refuses_wrong_version() {
    let bytes = head_of(
        "POST /v1/run HTTP/1.0",
        "Content-Type: application/json\r\nContent-Length: 10\r\n",
    );
    assert_eq!(
        sandbox::parse_head(&bytes, "/v1/run").unwrap_err().status,
        400
    );
}

#[test]
fn head_refuses_missing_content_length() {
    let bytes = head_of(
        "POST /v1/run HTTP/1.1",
        "Content-Type: application/json\r\n",
    );
    assert_eq!(
        sandbox::parse_head(&bytes, "/v1/run").unwrap_err().status,
        411
    );
}

#[test]
fn head_refuses_missing_content_type() {
    let bytes = head_of("POST /v1/run HTTP/1.1", "Content-Length: 10\r\n");
    assert_eq!(
        sandbox::parse_head(&bytes, "/v1/run").unwrap_err().status,
        415
    );
}

#[test]
fn head_refuses_wrong_content_type() {
    let bytes = head_of(
        "POST /v1/run HTTP/1.1",
        "Content-Type: text/plain\r\nContent-Length: 10\r\n",
    );
    assert_eq!(
        sandbox::parse_head(&bytes, "/v1/run").unwrap_err().status,
        415
    );
}

#[test]
fn head_refuses_duplicate_content_length() {
    let bytes = head_of(
        "POST /v1/run HTTP/1.1",
        "Content-Type: application/json\r\nContent-Length: 1\r\nContent-Length: 2\r\n",
    );
    assert_eq!(
        sandbox::parse_head(&bytes, "/v1/run").unwrap_err().status,
        400
    );
}

#[test]
fn head_refuses_unknown_header() {
    let bytes = head_of(
        "POST /v1/run HTTP/1.1",
        "Content-Type: application/json\r\nContent-Length: 10\r\nX-Secret: v\r\n",
    );
    assert_eq!(
        sandbox::parse_head(&bytes, "/v1/run").unwrap_err().status,
        400
    );
}

#[test]
fn head_refuses_unsupported_connection() {
    let bytes = head_of(
        "POST /v1/run HTTP/1.1",
        "Content-Type: application/json\r\nContent-Length: 10\r\nConnection: keep-alive\r\n",
    );
    assert_eq!(
        sandbox::parse_head(&bytes, "/v1/run").unwrap_err().status,
        400
    );
}

#[test]
fn head_accepts_close_connection_and_expect() {
    let bytes = head_of(
        "POST /v1/run HTTP/1.1",
        "Content-Type: application/json\r\nContent-Length: 10\r\nConnection: close\r\nExpect: 100-continue\r\n",
    );
    let head = sandbox::parse_head(&bytes, "/v1/run").unwrap();
    assert!(head.expect_continue);
}

#[test]
fn head_refuses_expect_anything_else() {
    let bytes = head_of(
        "POST /v1/run HTTP/1.1",
        "Content-Type: application/json\r\nContent-Length: 10\r\nExpect: 500\r\n",
    );
    assert_eq!(
        sandbox::parse_head(&bytes, "/v1/run").unwrap_err().status,
        400
    );
}

#[test]
fn head_refuses_oversized_body() {
    let bytes = head_of(
        "POST /v1/run HTTP/1.1",
        "Content-Type: application/json\r\nContent-Length: 200000\r\n",
    );
    assert_eq!(
        sandbox::parse_head(&bytes, "/v1/run").unwrap_err().status,
        413
    );
}

// ── Framing and listen validation ──────────────────────────────────

#[test]
fn refusal_response_carries_class_and_message_only() {
    let response =
        sandbox::refusal_response(400, "Bad Request", "malformed_json", "never echoes values");
    let text = String::from_utf8(response).unwrap();
    assert!(text.starts_with("HTTP/1.1 400 Bad Request\r\n"));
    assert!(text.contains("Connection: close"));
    assert!(text.contains("\"class\":\"malformed_json\""));
    assert!(text.contains("\"message\":\"never echoes values\""));
    assert!(!text.contains("echo hello"));
}

#[test]
fn chunked_framing_is_well_formed() {
    let line = "{\"type\":\"console\",\"line\":\"hello\"}";
    let event = sandbox::chunked_event(line);
    let text = String::from_utf8(event).unwrap();
    assert!(text.ends_with("\r\n"));
    let (hex, rest) = text.split_once("\r\n").unwrap();
    assert_eq!(hex, format!("{:X}", line.len()));
    assert_eq!(rest.trim_end(), line);
    assert_eq!(sandbox::chunked_terminator(), b"0\r\n\r\n");
}

#[test]
fn listen_addr_validation() {
    assert_eq!(
        sandbox::parse_listen_addr("127.0.0.1:9473").unwrap(),
        ("127.0.0.1".to_owned(), 9473)
    );
    assert!(sandbox::parse_listen_addr("::1:9473").is_ok());
    assert!(sandbox::parse_listen_addr("0.0.0.0:9473").is_err());
    assert!(sandbox::parse_listen_addr("127.0.0.1:0").is_err());
    assert!(sandbox::parse_listen_addr("127.0.0.1").is_err());
    assert!(sandbox::parse_listen_addr("127.0.0.1:bad").is_err());
    assert!(sandbox::parse_listen_addr("example.com:443").is_err());
}

#[test]
fn evaluate_request_empty_snippet_is_rejected_at_parse_time() {
    // Empty snippet is refused at parse time, before evaluation.
    let body = "{\"snippet\":\"\",\"policy\":{\"max_snippet_bytes\":1,\"max_seconds\":1,\"max_console_bytes\":1}}";
    assert!(sandbox::parse_request(body.as_bytes()).is_err());
}

#[test]
fn policy_ceilings_enforced_at_parse_time() {
    // The ceilings are SNIPPET_CEILING / SECONDS_CEILING / CONSOLE_CEILING.
    assert_eq!(sandbox::SNIPPET_CEILING, 64 * 1024);
    assert_eq!(sandbox::SECONDS_CEILING, 60);
    assert_eq!(sandbox::CONSOLE_CEILING, 1024 * 1024);
    assert_eq!(sandbox::BODY_CEILING, 192 * 1024);
}
