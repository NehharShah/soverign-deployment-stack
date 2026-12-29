#![forbid(unsafe_code)]
//! Issue #359: violation alerting — bounded alert construction, JSON feed
//! sink, webhook request builder.

use sovereign::alerter::{
    AlerterError, DEFAULT_SINK_BYTES, MAX_SINK_BYTES, ViolationAlert, alert_line, emit_to_file,
    webhook_request,
};

fn alert() -> ViolationAlert {
    ViolationAlert::new(
        "out_of_path",
        "the declared path does not match the approved path",
        "tiny-ml-serving",
        "2026-12-29T00:00:00Z",
    )
    .expect("alert")
}

#[test]
fn alert_fields_are_stored() {
    let alert = alert();
    assert_eq!(alert.class(), "out_of_path");
    assert_eq!(
        alert.reason(),
        "the declared path does not match the approved path"
    );
    assert_eq!(alert.principal(), "tiny-ml-serving");
    assert_eq!(alert.recorded_at(), "2026-12-29T00:00:00Z");
}

#[test]
fn empty_fields_refuse() {
    for (class, reason, principal, at) in [
        ("", "reason", "principal", "2026-12-29T00:00:00Z"),
        ("class", "", "principal", "2026-12-29T00:00:00Z"),
        ("class", "reason", "", "2026-12-29T00:00:00Z"),
        ("class", "reason", "principal", ""),
    ] {
        assert_eq!(
            ViolationAlert::new(class, reason, principal, at),
            Err(AlerterError::InvalidAlert)
        );
    }
}

#[test]
fn control_bytes_and_overlength_refuse() {
    assert_eq!(
        ViolationAlert::new("class\n", "reason", "principal", "2026-12-29T00:00:00Z"),
        Err(AlerterError::InvalidAlert)
    );
    assert_eq!(
        ViolationAlert::new("class", "reason\x7f", "principal", "2026-12-29T00:00:00Z"),
        Err(AlerterError::InvalidAlert)
    );
    let long_reason = "r".repeat(513);
    assert_eq!(
        ViolationAlert::new("class", &long_reason, "principal", "2026-12-29T00:00:00Z"),
        Err(AlerterError::InvalidAlert)
    );
}

#[test]
fn non_ascii_refuses() {
    assert_eq!(
        ViolationAlert::new("class", "reason", "principa\u{e9}l", "2026-12-29T00:00:00Z"),
        Err(AlerterError::InvalidAlert)
    );
}

#[test]
fn alert_line_is_parseable_json_with_fixed_shape() {
    let alert = alert();
    let line = alert_line(&alert);
    let parsed: serde_json::Value = serde_json::from_str(&line).expect("parses");
    assert_eq!(parsed["type"], "policy_violation");
    assert_eq!(parsed["class"], "out_of_path");
    assert_eq!(
        parsed["reason"],
        "the declared path does not match the approved path"
    );
    assert_eq!(parsed["principal"], "tiny-ml-serving");
    assert_eq!(parsed["recorded_at"], "2026-12-29T00:00:00Z");
    let keys: Vec<&str> = parsed
        .as_object()
        .expect("object")
        .keys()
        .map(|k| k.as_str())
        .collect();
    assert_eq!(keys.len(), 5, "fixed field set, no extras");
}

#[test]
fn file_sink_appends_and_bounds() {
    let dir = std::env::temp_dir().join(format!(
        "alert-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("feed.jsonl");
    let alert = alert();
    emit_to_file(&path, &alert, DEFAULT_SINK_BYTES).expect("first append");
    emit_to_file(&path, &alert, DEFAULT_SINK_BYTES).expect("second append");
    let text = std::fs::read_to_string(&path).unwrap();
    assert_eq!(text.lines().count(), 2);
    assert!(text.contains("policy_violation"));
    // Bounded growth: a cap below the current size refuses.
    let before = std::fs::metadata(&path).unwrap().len();
    assert_eq!(
        emit_to_file(&path, &alert, before + 1),
        Err(AlerterError::SinkFull)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn file_sink_never_truncates_on_over_cap() {
    let dir = std::env::temp_dir().join(format!(
        "alert-test-cap-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("feed.jsonl");
    let alert = alert();
    emit_to_file(&path, &alert, MAX_SINK_BYTES).unwrap();
    let before = std::fs::read_to_string(&path).unwrap();
    // Even if the cap is set above the current size, the
    // second append would exceed it? No: the second append succeeds
    // while it fits. The real failure class is growth past the cap:
    let size_before = before.len() as u64;
    let _ = emit_to_file(&path, &alert, size_before); // exactly at cap — refused
    let after = std::fs::read_to_string(&path).unwrap();
    assert_eq!(
        after.len() as u64,
        size_before,
        "the cap must refuse the growth"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn webhook_request_framing() {
    let alert = alert();
    let request = webhook_request("https://alerts.example.com/hook", &alert).expect("request");
    let text = String::from_utf8(request).unwrap();
    assert!(text.starts_with("POST /hook HTTP/1.1\r\n"));
    assert!(text.contains("Host: alerts.example.com\r\n"));
    assert!(text.contains("Content-Type: application/json\r\n"));
    assert!(text.contains("Content-Length: "));
    assert!(text.contains("Connection: close\r\n"));
    assert!(text.contains("\"type\":\"policy_violation\""));
}

#[test]
fn webhook_refuses_non_https_and_messy_endpoints() {
    let alert = alert();
    for endpoint in [
        "http://alerts.example.com/hook",
        "https://",
        "https://alerts.example.com/hook name",
        "ftp://alerts.example.com/hook",
        "https://.example.com/hook",
        "https://alerts.example.com./hook",
    ] {
        assert_eq!(
            webhook_request(endpoint, &alert),
            Err(AlerterError::InvalidEndpoint),
            "endpoint: {endpoint}"
        );
    }
}
