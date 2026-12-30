#![forbid(unsafe_code)]
//! Issue #365: the HTTP-triggered inference service core — strict request
//! parsing, policy gate, egress-policy validation, refusal framing, and the
//! shared head/listener validation. The hardware limb (the actual jailer
//! launch) stays behind SOVEREIGN_KVM_TEST_HOST=1 + root + /dev/kvm and is
//! never exercised here; every offline function is exercised.

use sovereign::inference::{self, Policy, Refusal, Request, valid_egress_host};

fn valid_request_body() -> String {
    "{\"prompt\":\"summarize the release notes\",\"policy\":{\"max_prompt_bytes\":4096,\"max_seconds\":10,\"max_output_bytes\":262144,\"egress_hosts\":[\"inference.example.com\",\"api.example.com\"]}}"
        .to_owned()
}

fn valid_request() -> Request {
    inference::parse_request(valid_request_body().as_bytes()).unwrap()
}

// ── Request parsing ───────────────────────────────────────────────

#[test]
fn valid_request_parses() {
    let request = valid_request();
    assert_eq!(request.prompt, "summarize the release notes");
    assert_eq!(
        request.policy,
        Policy {
            max_prompt_bytes: 4096,
            max_seconds: 10,
            max_output_bytes: 262144,
            egress_hosts: vec![
                "api.example.com".to_owned(),
                "inference.example.com".to_owned()
            ],
        }
    );
    assert!(inference::evaluate_request(&request).is_ok());
}

#[test]
fn valid_request_dedupes_and_sorts_egress_hosts() {
    let body = "{\"prompt\":\"p\",\"policy\":{\"max_prompt_bytes\":1024,\"max_seconds\":5,\"max_output_bytes\":1024,\"egress_hosts\":[\"b.example.com\",\"a.example.com\",\"b.example.com\"]}}";
    let request = inference::parse_request(body.as_bytes()).unwrap();
    assert_eq!(
        request.policy.egress_hosts,
        vec!["a.example.com".to_owned(), "b.example.com".to_owned()]
    );
}

#[test]
fn empty_egress_allowlist_is_a_valid_explicit_no_egress() {
    let body = "{\"prompt\":\"p\",\"policy\":{\"max_prompt_bytes\":1024,\"max_seconds\":5,\"max_output_bytes\":1024,\"egress_hosts\":[]}}";
    let request = inference::parse_request(body.as_bytes()).unwrap();
    assert!(request.policy.egress_hosts.is_empty());
}

#[test]
fn malformed_json_refuses() {
    for body in [
        "not json",
        "{\"prompt\": \"echo\"",
        "{\"prompt\":\"echo\",\"prompt\":\"echo\",\"policy\":{\"max_prompt_bytes\":1,\"max_seconds\":1,\"max_output_bytes\":1,\"egress_hosts\":[]}}",
        "{\"prompt\":\"echo\",\"policy\":{\"max_seconds\":1,\"max_output_bytes\":1,\"max_prompt_bytes\":1,\"egress_hosts\":[],\"max_seconds\":2}}",
        "[{}]",
        "\"not-an-object\"",
    ] {
        assert_eq!(
            inference::parse_request(body.as_bytes()),
            Err(Refusal::MalformedJson),
            "body: {body}"
        );
    }
}

#[test]
fn unknown_top_level_field_refuses() {
    let body = "{\"prompt\":\"p\",\"policy\":{\"max_prompt_bytes\":1024,\"max_seconds\":5,\"max_output_bytes\":1024,\"egress_hosts\":[]},\"extra\":\"x\"}";
    assert_eq!(
        inference::parse_request(body.as_bytes()),
        Err(Refusal::UnknownField)
    );
}

#[test]
fn unknown_policy_field_refuses() {
    let body = "{\"prompt\":\"p\",\"policy\":{\"max_prompt_bytes\":1024,\"max_seconds\":5,\"max_output_bytes\":1024,\"egress_hosts\":[],\"net_mode\":\"open\"}}";
    assert_eq!(
        inference::parse_request(body.as_bytes()),
        Err(Refusal::UnknownField)
    );
}

#[test]
fn missing_prompt_refuses() {
    let body = "{\"policy\":{\"max_prompt_bytes\":1024,\"max_seconds\":5,\"max_output_bytes\":1024,\"egress_hosts\":[]}}";
    assert_eq!(
        inference::parse_request(body.as_bytes()),
        Err(Refusal::MissingField)
    );
}

#[test]
fn missing_policy_refuses() {
    let body = "{\"prompt\":\"p\"}";
    assert_eq!(
        inference::parse_request(body.as_bytes()),
        Err(Refusal::MissingField)
    );
}

#[test]
fn missing_policy_member_refuses() {
    let body = "{\"prompt\":\"p\",\"policy\":{\"max_seconds\":5,\"max_output_bytes\":1024,\"egress_hosts\":[]}}";
    assert_eq!(
        inference::parse_request(body.as_bytes()),
        Err(Refusal::MissingField)
    );
}

#[test]
fn missing_egress_hosts_refuses() {
    let body = "{\"prompt\":\"p\",\"policy\":{\"max_prompt_bytes\":1024,\"max_seconds\":5,\"max_output_bytes\":1024}}";
    assert_eq!(
        inference::parse_request(body.as_bytes()),
        Err(Refusal::MissingField)
    );
}

#[test]
fn wrong_types_refuse() {
    let case = |prompt_field: &str, policy_field: &str| {
        format!("{{\"prompt\":{prompt_field},\"policy\":{policy_field}}}")
    };
    // prompt as number
    assert_eq!(
        inference::parse_request(case("42", "{\"max_prompt_bytes\":1024,\"max_seconds\":5,\"max_output_bytes\":1024,\"egress_hosts\":[]}").as_bytes()),
        Err(Refusal::WrongType)
    );
    // policy as array
    assert_eq!(
        inference::parse_request(case("\"p\"", "[1,2]").as_bytes()),
        Err(Refusal::WrongType)
    );
    // egress_hosts as string
    assert_eq!(
        inference::parse_request(case("\"p\"", "{\"max_prompt_bytes\":1024,\"max_seconds\":5,\"max_output_bytes\":1024,\"egress_hosts\":\"nope\"}").as_bytes()),
        Err(Refusal::WrongType)
    );
    // non-string host entry
    assert_eq!(
        inference::parse_request(case("\"p\"", "{\"max_prompt_bytes\":1024,\"max_seconds\":5,\"max_output_bytes\":1024,\"egress_hosts\":[42]}").as_bytes()),
        Err(Refusal::WrongType)
    );
    // numeric policy limit
    assert_eq!(
        inference::parse_request(case("\"p\"", "{\"max_prompt_bytes\":\"4096\",\"max_seconds\":5,\"max_output_bytes\":1024,\"egress_hosts\":[]}").as_bytes()),
        Err(Refusal::WrongType)
    );
}

#[test]
fn empty_prompt_refuses() {
    let body = "{\"prompt\":\"\",\"policy\":{\"max_prompt_bytes\":1024,\"max_seconds\":5,\"max_output_bytes\":1024,\"egress_hosts\":[]}}";
    assert_eq!(
        inference::parse_request(body.as_bytes()),
        Err(Refusal::PromptEmpty)
    );
}

#[test]
fn oversized_prompt_refuses() {
    let body = format!(
        "{{\"prompt\":\"{}\",\"policy\":{{\"max_prompt_bytes\":{},\"max_seconds\":5,\"max_output_bytes\":1024,\"egress_hosts\":[]}}}}",
        "a".repeat(65 * 1024),
        65536
    );
    assert_eq!(
        inference::parse_request(body.as_bytes()),
        Err(Refusal::PromptTooLarge)
    );
}

#[test]
fn oversized_body_refuses() {
    let body = "[".to_owned() + &" ".repeat(200_000);
    assert_eq!(
        inference::parse_request(body.as_bytes()),
        Err(Refusal::BodyTooLarge)
    );
}

#[test]
fn policy_out_of_range_refuses() {
    let policy = |max_prompt: u64, max_seconds: u64, max_output: u64| {
        format!(
            "{{\"prompt\":\"p\",\"policy\":{{\"max_prompt_bytes\":{max_prompt},\"max_seconds\":{max_seconds},\"max_output_bytes\":{max_output},\"egress_hosts\":[]}}}}"
        )
    };
    assert_eq!(
        inference::parse_request(policy(0, 5, 1024).as_bytes()),
        Err(Refusal::PolicyOutOfRange)
    );
    assert_eq!(
        inference::parse_request(policy(65 * 1024, 5, 1024).as_bytes()),
        Err(Refusal::PolicyOutOfRange)
    );
    assert_eq!(
        inference::parse_request(policy(1024, 0, 1024).as_bytes()),
        Err(Refusal::PolicyOutOfRange)
    );
    assert_eq!(
        inference::parse_request(policy(1024, 61, 1024).as_bytes()),
        Err(Refusal::PolicyOutOfRange)
    );
    assert_eq!(
        inference::parse_request(policy(1024, 5, 0).as_bytes()),
        Err(Refusal::PolicyOutOfRange)
    );
    assert_eq!(
        inference::parse_request(policy(1024, 5, 1024 * 1024 + 1).as_bytes()),
        Err(Refusal::PolicyOutOfRange)
    );
}

#[test]
fn policy_enforced_at_evaluation() {
    let body = "{\"prompt\":\"1234567890\",\"policy\":{\"max_prompt_bytes\":8,\"max_seconds\":5,\"max_output_bytes\":1024,\"egress_hosts\":[]}}";
    let request = inference::parse_request(body.as_bytes()).unwrap();
    assert_eq!(
        inference::evaluate_request(&request),
        Err(Refusal::PromptExceedsPolicy)
    );
}

// ── Egress policy validation ──────────────────────────────────────

#[test]
fn valid_hostnames_are_accepted() {
    for host in [
        "example.com",
        "inference.example.com",
        "api.example.com",
        "a.b.c.d.example.com",
        "localhost",
        "my-host.example.com",
    ] {
        assert!(valid_egress_host(host), "host: {host}");
    }
}

#[test]
fn malformed_hostnames_are_rejected() {
    for host in [
        "",
        "Example.com",
        "example.com.",
        "exa mple.com",
        "example..com",
        ".example.com",
        "example.com.",
        "wild*.example.com",
        "http://example.com",
        "https://example.com",
        "example.com/path",
        "example.com:443",
        "user@example.com",
        "user:secret@example.com",
        "-example.com",
        "example-.com",
        "exa-mple..com",
        "example.com:8080",
        "example.com/path?q=1",
        "example.com/../x",
    ] {
        assert!(!valid_egress_host(host), "host: {host}");
    }
}

#[test]
fn oversized_and_excess_hosts_are_rejected() {
    // One host over the length ceiling: 254 chars (one label over 63).
    let long_host = format!("{:0>250}.com", "");
    assert!(!valid_egress_host(&long_host));

    // Nine hosts in the raw array (over the ceiling, even after dedup
    // at the canonical-set level).
    let hosts: Vec<String> = (0..9)
        .map(|index| format!("host{index}.example.com"))
        .collect();
    let body = format!(
        "{{\"prompt\":\"p\",\"policy\":{{\"max_prompt_bytes\":1024,\"max_seconds\":5,\"max_output_bytes\":1024,\"egress_hosts\":[{}]}}}}",
        hosts
            .iter()
            .map(|h| format!("\"{h}\""))
            .collect::<Vec<_>>()
            .join(",")
    );
    assert_eq!(
        inference::parse_request(body.as_bytes()),
        Err(Refusal::EgressMalformed)
    );

    // Eight max-length-per-host-length hosts (within their caps) are
    // valid; the count cap is what refuses the ninth.
    let hosts: Vec<String> = (0..8)
        .map(|index| format!("{:0>60}{index}.example.com", ""))
        .collect();
    let body = format!(
        "{{\"prompt\":\"p\",\"policy\":{{\"max_prompt_bytes\":1024,\"max_seconds\":5,\"max_output_bytes\":1024,\"egress_hosts\":[{}]}}}}",
        hosts
            .iter()
            .map(|h| format!("\"{h}\""))
            .collect::<Vec<_>>()
            .join(",")
    );
    assert!(inference::parse_request(body.as_bytes()).is_ok());
}

// ── HTTP head + framing (shared lane framework) ────────────────────

fn head_of(line: &str, headers: &str) -> Vec<u8> {
    format!("{}\r\n{}\r\n", line, headers).into_bytes()
}

#[test]
fn head_parses_valid_infer_request() {
    let bytes = head_of(
        "POST /v1/infer HTTP/1.1",
        "Content-Type: application/json\r\nContent-Length: 10\r\n",
    );
    let head = inference::parse_head(&bytes).unwrap();
    assert_eq!(head.content_length, 10);
    assert!(!head.expect_continue);
}

#[test]
fn head_refuses_wrong_path() {
    let bytes = head_of(
        "POST /v1/run HTTP/1.1",
        "Content-Type: application/json\r\nContent-Length: 10\r\n",
    );
    assert_eq!(inference::parse_head(&bytes).unwrap_err().status, 404);
}

#[test]
fn listener_validation_is_loopback_only() {
    assert!(inference::parse_listen_addr("127.0.0.1:9474").is_ok());
    assert!(inference::parse_listen_addr("::1:9474").is_ok());
    assert!(inference::parse_listen_addr("10.0.0.1:9474").is_err());
    assert!(inference::parse_listen_addr("127.0.0.1:0").is_err());
    assert!(inference::parse_listen_addr("127.0.0.1").is_err());
}

// ── Refusal framing + status mapping ───────────────────────────────

#[test]
fn refusal_mapping_is_stable() {
    assert_eq!(inference::Refusal::EgressMalformed.status(), 422);
    assert_eq!(inference::Refusal::PromptEmpty.status(), 422);
    assert_eq!(inference::Refusal::PromptTooLarge.status(), 413);
    assert_eq!(inference::Refusal::BodyTooLarge.status(), 413);
    assert_eq!(inference::Refusal::MalformedJson.status(), 400);
    assert_eq!(inference::Refusal::UnknownField.status(), 400);
    assert_eq!(inference::Refusal::MissingField.status(), 400);
    assert_eq!(inference::Refusal::WrongType.status(), 400);
    assert_eq!(inference::Refusal::PolicyOutOfRange.status(), 422);
    assert_eq!(inference::Refusal::PromptExceedsPolicy.status(), 422);

    let body = inference::refusal_body(inference::Refusal::EgressMalformed.class(), "x");
    let text = String::from_utf8(body).unwrap();
    assert!(text.contains("\"class\":\"egress_malformed\""));
    assert!(!text.contains("\"prompt\""));
}
