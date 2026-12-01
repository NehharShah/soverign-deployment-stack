#![forbid(unsafe_code)]
//! Acceptance tests for issue #27: a versioned, fail-closed external decider
//! adapter — verdict before dispatch, timeout/malformed/late/crash/backpressure
//! never permit a request.

use sovereign::authority::Resource;
use sovereign::decider::{
    DeciderConfig, DeciderError, DeciderState, Decision, DenyClass, ExternalDecider, Outcome,
    RequestOutcome, RequestSpec,
};
use std::time::{Duration, Instant};

const HELLO_FRAME: &str = r#"{"kind":"hello","v":1}"#;
const HELLO_ACK: &str = r#"{"kind":"hello_ack","v":1}"#;

fn resource(name: &str) -> Resource {
    Resource::new("payments", "account-a", name).expect("resource")
}

fn config() -> DeciderConfig {
    DeciderConfig::new(2, Duration::from_millis(500)).expect("config")
}

fn lease_for(
    connector: &mut ExternalDecider,
    spec: &RequestSpec,
) -> sovereign::decider::RequestLease {
    match connector.start_request(spec) {
        Ok(lease) => lease,
        Err(error) => panic!("expected admission, got {error:?}"),
    }
}

fn deny_start(outcome: Result<sovereign::decider::RequestLease, DeciderError>) -> DeciderError {
    match outcome {
        Ok(_) => panic!("expected denial"),
        Err(error) => error,
    }
}

fn allow_verdict(id: u64, reason: Option<&str>) -> Vec<u8> {
    let reason = reason
        .map(|r| format!(r#","reason":"{}""#, r))
        .unwrap_or_default();
    format!(
        r#"{{"kind":"verdict","v":1,"id":{id},"allow":true{reason}}}"#,
        reason = reason
    )
    .into_bytes()
}

fn deny_verdict(id: u64, reason: Option<&str>) -> Vec<u8> {
    let reason = reason
        .map(|r| format!(r#","reason":"{}""#, r))
        .unwrap_or_default();
    format!(
        r#"{{"kind":"verdict","v":1,"id":{id},"allow":false{reason}}}"#,
        reason = reason
    )
    .into_bytes()
}

fn negotiated() -> ExternalDecider {
    let mut connector = ExternalDecider::new(config());
    let hello = connector.hello().expect("hello");
    assert_eq!(hello, HELLO_FRAME.as_bytes());
    connector
        .finish_hello(HELLO_ACK.as_bytes())
        .expect("finish_hello");
    connector
}

fn spec() -> RequestSpec {
    RequestSpec::new("payment.create", resource("intents")).expect("spec")
}

fn expected_audit_summary(
    request_id: u64,
    decision: Decision,
    reason: DenyClass,
    sanitized_reason: Option<&str>,
    outcome: Outcome,
) -> String {
    let quoted = match sanitized_reason {
        Some(r) => serde_json::to_string(r).expect("reason quotes"),
        None => "<none>".to_owned(),
    };
    format!(
        "operation=payment.create resource=payments/account-a/intents protocol_version=1 request_id={request_id} decision={decision:?} reason={reason:?} sanitized_reason={quoted} outcome={outcome:?}"
    )
}

fn spin_past_deadline(deadline: Instant) {
    while Instant::now() <= deadline {
        std::hint::spin_loop();
    }
}

#[test]
fn hello_and_happy_allow_path() {
    let mut connector = ExternalDecider::new(config());
    assert_eq!(connector.state(), DeciderState::Uninitialized);

    let frame = connector.hello().expect("hello");
    assert_eq!(frame, HELLO_FRAME.as_bytes());
    assert_eq!(connector.state(), DeciderState::AwaitingHello);

    connector
        .finish_hello(HELLO_ACK.as_bytes())
        .expect("finish_hello");
    assert_eq!(connector.state(), DeciderState::Negotiated);

    let lease = lease_for(&mut connector, &spec());

    // The frame carries exactly id plus the bounded fields — nothing else.
    let parsed: serde_json::Value = serde_json::from_slice(lease.frame()).expect("frame parses");
    assert_eq!(parsed["kind"], "request");
    assert_eq!(parsed["v"], 1);
    assert_eq!(parsed["id"], lease.id());
    assert_eq!(parsed["op"], "payment.create");
    assert_eq!(parsed["ns"], "payments");
    assert_eq!(parsed["owner"], "account-a");
    assert_eq!(parsed["name"], "intents");
    assert!(lease.frame().len() <= 4096);

    let audit = match connector.complete_request(lease, &allow_verdict(0, None)) {
        RequestOutcome::Allowed { audit } => audit,
        other => panic!("expected allow, got {other:?}"),
    };
    assert_eq!(audit.decision(), sovereign::decider::Decision::Allow);
    assert_eq!(audit.reason(), DenyClass::Permitted);
    assert_eq!(audit.outcome(), sovereign::decider::Outcome::Dispatched);
    // The first request id must be 0 — see the admission contract below.
    assert_eq!(audit.request_id(), 0);

    assert_eq!(connector.effects(), 1);
    assert_eq!(connector.in_flight(), 0);
}

#[test]
fn hello_twice_and_renegotiation_are_refused() {
    // Finishing an unstarted handshake refuses.
    let mut fresh = ExternalDecider::new(config());
    assert_eq!(
        fresh.finish_hello(HELLO_ACK.as_bytes()).unwrap_err(),
        DeciderError::Refused
    );
    assert_eq!(fresh.state(), DeciderState::Uninitialized);

    let mut connector = ExternalDecider::new(config());
    connector.hello().expect("hello");

    // Re-sending hello while awaiting ack refuses.
    assert_eq!(connector.hello().unwrap_err(), DeciderError::Refused);
    assert_eq!(connector.state(), DeciderState::AwaitingHello);

    // Negotiate — then finishing again is refused.
    connector
        .finish_hello(HELLO_ACK.as_bytes())
        .expect("finish_hello");
    assert_eq!(
        connector.finish_hello(HELLO_ACK.as_bytes()).unwrap_err(),
        DeciderError::Refused
    );
    assert_eq!(connector.state(), DeciderState::Negotiated);

    // After Negotiated, calling hello again refuses.
    assert_eq!(connector.hello().unwrap_err(), DeciderError::Refused);
}

#[test]
fn ack_refusals_refuse_the_session_permanently() {
    // Garbage ack.
    let mut connector = ExternalDecider::new(config());
    connector.hello().expect("hello");
    assert_eq!(
        connector.finish_hello(b"this is not JSON").unwrap_err(),
        DeciderError::MalformedFrame
    );
    assert_eq!(connector.state(), DeciderState::Refused);

    // Persistent refusal — all later requests are denied, not queued.
    assert_eq!(
        deny_start(connector.start_request(&spec())),
        DeciderError::Refused
    );
    assert_eq!(connector.effects(), 0);

    // Wrong-version ack — permanent refusal, not a retryable error.
    let mut connector = ExternalDecider::new(config());
    connector.hello().expect("hello");
    assert_eq!(
        connector
            .finish_hello(br#"{"kind":"hello_ack","v":2}"#)
            .unwrap_err(),
        DeciderError::UnsupportedVersion
    );
    assert_eq!(connector.state(), DeciderState::Refused);
    assert_eq!(
        deny_start(connector.start_request(&spec())),
        DeciderError::Refused
    );

    // Wrong-kind ack.
    let mut connector = ExternalDecider::new(config());
    connector.hello().expect("hello");
    assert_eq!(
        connector
            .finish_hello(br#"{"kind":"hello","v":1}"#)
            .unwrap_err(),
        DeciderError::MalformedFrame
    );
    assert_eq!(connector.state(), DeciderState::Refused);

    // Unknown fields — strict decode.
    let mut connector = ExternalDecider::new(config());
    connector.hello().expect("hello");
    assert_eq!(
        connector
            .finish_hello(br#"{"kind":"hello_ack","v":1,"mode":"unsafe"}"#)
            .unwrap_err(),
        DeciderError::MalformedFrame
    );
    assert_eq!(connector.state(), DeciderState::Refused);
}

#[test]
fn requests_before_negotiation_are_denied() {
    // Before any hello.
    let mut connector = ExternalDecider::new(config());
    assert_eq!(
        deny_start(connector.start_request(&spec())),
        DeciderError::Uninitialized
    );

    // After hello is sent but the ack is missing.
    let mut connector = ExternalDecider::new(config());
    connector.hello().expect("hello");
    assert_eq!(
        deny_start(connector.start_request(&spec())),
        DeciderError::Uninitialized
    );

    assert_eq!(connector.effects(), 0);
}

#[test]
fn deny_verdict_is_classified_and_has_no_effect() {
    let mut connector = negotiated();

    let lease = lease_for(&mut connector, &spec());
    let audit = match connector.complete_request(lease, &deny_verdict(0, Some("policy denied"))) {
        RequestOutcome::Denied { audit, error } => {
            assert_eq!(error, DeciderError::DenyVerdict);
            audit
        }
        other => panic!("expected denial, got {other:?}"),
    };
    assert_eq!(audit.decision(), sovereign::decider::Decision::Deny);
    assert_eq!(audit.reason(), DenyClass::DenyVerdict);
    assert_eq!(audit.outcome(), sovereign::decider::Outcome::NoSideEffect);
    assert_eq!(audit.protocol_version(), 1);
    assert_eq!(connector.effects(), 0);
    assert_eq!(connector.in_flight(), 0);

    assert_eq!(
        audit.redacted_summary(),
        expected_audit_summary(
            0,
            Decision::Deny,
            DenyClass::DenyVerdict,
            Some("policy denied"),
            Outcome::NoSideEffect,
        )
    );
}

#[test]
fn timeout_after_deadline_is_timed_out() {
    let config = DeciderConfig::new(2, Duration::from_millis(1)).expect("config");
    let mut connector = ExternalDecider::new(config);
    connector.hello().expect("hello");
    connector
        .finish_hello(HELLO_ACK.as_bytes())
        .expect("finish_hello");

    let lease = lease_for(&mut connector, &spec());
    spin_past_deadline(lease.deadline());

    let outcome = connector.complete_request(lease, &allow_verdict(0, None));
    let audit = match outcome {
        RequestOutcome::TimedOut { audit } => audit,
        other => panic!("expected timeout, got {other:?}"),
    };
    assert_eq!(audit.outcome(), Outcome::TimedOut);
    assert_eq!(audit.decision(), Decision::Deny);
    assert_eq!(audit.reason(), DenyClass::Timeout);
    assert_eq!(
        audit.redacted_summary(),
        expected_audit_summary(
            0,
            Decision::Deny,
            DenyClass::Timeout,
            None,
            Outcome::TimedOut
        )
    );
    assert_eq!(connector.effects(), 0);
    assert_eq!(connector.in_flight(), 0);
}

#[test]
fn late_verdict_after_deadline_never_permits() {
    let config = DeciderConfig::new(1, Duration::from_millis(1)).expect("config");
    let mut connector = ExternalDecider::new(config);
    connector.hello().expect("hello");
    connector
        .finish_hello(HELLO_ACK.as_bytes())
        .expect("finish_hello");

    let lease = lease_for(&mut connector, &spec());
    spin_past_deadline(lease.deadline());

    // A well-formed allow verdict that arrives after the deadline is still denied.
    let frame = allow_verdict(lease.id(), Some("late allow"));
    let outcome = connector.complete_request(lease, &frame);
    let audit = match outcome {
        RequestOutcome::TimedOut { audit } => audit,
        other => panic!("expected late verdict timeout, got {other:?}"),
    };
    assert_eq!(audit.reason(), DenyClass::Timeout);
    assert_eq!(audit.outcome(), Outcome::TimedOut);
    assert_eq!(connector.effects(), 0);
}

#[test]
fn malformed_verdict_is_classified() {
    for (name, frame) in [
        ("garbage", b"not a json frame".as_slice()),
        ("empty", b"".as_slice()),
        (
            "unknown kind",
            br#"{"kind":"request","v":1,"id":0,"op":"x","ns":"n","owner":"o","name":"m"}"#
                .as_slice(),
        ),
        (
            "unknown fields",
            br#"{"kind":"verdict","v":1,"id":0,"allow":true,"secret":"abc"}"#.as_slice(),
        ),
        ("oversized", &vec![b'x'; 5000]),
    ] {
        let mut connector = negotiated();
        let lease = lease_for(&mut connector, &spec());
        let id = lease.id();
        let outcome = connector.complete_request(lease, frame);
        let (audit, error) = match outcome {
            RequestOutcome::Denied { audit, error } => (audit, error),
            other => panic!("expected denial for {name}, got {other:?}"),
        };
        assert_eq!(error, DeciderError::MalformedFrame, "{name}");
        assert_eq!(audit.decision(), Decision::Deny);
        assert_eq!(audit.reason(), DenyClass::MalformedFrame);
        assert_eq!(audit.outcome(), Outcome::NoSideEffect);
        assert_eq!(audit.request_id(), id);
        assert_eq!(connector.effects(), 0, "{name}");
        assert_eq!(connector.in_flight(), 0, "{name}");
    }
}

#[test]
fn malformed_verdict_reason_is_rejected() {
    let long_reason = "x".repeat(129);
    for (name, reason_json) in [
        ("crlf", r#""reason":"ok\r\ninjected""#),
        ("control byte", r#""reason":"bad\x01byte""#),
        ("empty", r#""reason":"""#),
        ("over bound", &format!(r#""reason":"{long_reason}""#)),
    ] {
        let mut connector = negotiated();
        let lease = lease_for(&mut connector, &spec());
        let id = lease.id();
        let frame = format!(r#"{{"kind":"verdict","v":1,"id":{id},"allow":true,{reason_json}}}"#);
        let outcome = connector.complete_request(lease, frame.as_bytes());
        let (audit, error) = match outcome {
            RequestOutcome::Denied { audit, error } => (audit, error),
            other => panic!("expected denial for {name}, got {other:?}"),
        };
        assert_eq!(error, DeciderError::MalformedFrame, "{name}");
        assert_eq!(audit.reason(), DenyClass::MalformedFrame);
        assert_eq!(connector.effects(), 0, "{name}");
    }
}

#[test]
fn wrong_version_verdict_denies() {
    let mut connector = negotiated();
    let lease = lease_for(&mut connector, &spec());
    let frame = br#"{"kind":"verdict","v":2,"id":0,"allow":true}"#;
    let outcome = connector.complete_request(lease, frame);
    let (_, error) = match outcome {
        RequestOutcome::Denied { error, .. } => ("version", error),
        other => panic!("expected denial, got {other:?}"),
    };
    assert_eq!(error, DeciderError::UnsupportedVersion);
    assert_eq!(connector.effects(), 0);
}

#[test]
fn mismatched_verdict_id_denies_without_borrowing_the_wrong_reason() {
    let mut connector = negotiated();

    let lease = lease_for(&mut connector, &spec());
    let id = lease.id();
    // A verdict built for a different request — its reason must never leak
    // into this lease's audit.
    let frame = allow_verdict(id + 99, Some("wrong-frame reason"));
    let outcome = connector.complete_request(lease, &frame);
    let (audit, error) = match outcome {
        RequestOutcome::Denied { audit, error } => (audit, error),
        other => panic!("expected denial, got {other:?}"),
    };
    assert_eq!(error, DeciderError::MismatchedVerdict);
    assert_eq!(audit.decision(), Decision::Deny);
    assert_eq!(audit.reason(), DenyClass::MismatchedVerdict);
    // The wrong frame's free-text reason must not be attached to this audit.
    assert_eq!(audit.sanitized_reason(), None);
    assert!(!audit.redacted_summary().contains("wrong-frame reason"));
    assert_eq!(connector.effects(), 0);
    assert_eq!(connector.in_flight(), 0);
}

#[test]
fn backpressure_denies_without_building_a_frame() {
    let mut connector = negotiated();

    let _lease_a = lease_for(&mut connector, &spec());
    let _lease_b = lease_for(&mut connector, &spec());
    assert_eq!(connector.in_flight(), 2);

    let error = deny_start(connector.start_request(&spec()));
    assert_eq!(error, DeciderError::Backpressure);
    assert_eq!(connector.effects(), 0);
    assert_eq!(connector.in_flight(), 2);
}

#[test]
fn leaked_lease_pins_slot_fail_closed() {
    let mut connector = negotiated();

    let lease_a = lease_for(&mut connector, &spec());
    let lease_b = lease_for(&mut connector, &spec());
    assert_eq!(connector.in_flight(), 2);

    // Decider crash: leases are never completed and the slots stay pinned.
    drop((lease_a, lease_b));
    assert_eq!(connector.in_flight(), 2);

    for _ in 0..3 {
        assert_eq!(
            deny_start(connector.start_request(&spec())),
            DeciderError::Backpressure
        );
    }
    assert_eq!(connector.effects(), 0);
    assert_eq!(connector.in_flight(), 2);
}

#[test]
fn complete_consumes_lease_once_no_double_effect() {
    let mut connector = negotiated();
    let lease = lease_for(&mut connector, &spec());
    let id = lease.id();
    assert_eq!(connector.in_flight(), 1);

    let outcome = connector.complete_request(lease, &allow_verdict(id, None));
    assert!(matches!(outcome, RequestOutcome::Allowed { .. }));
    assert_eq!(connector.in_flight(), 0);
    assert_eq!(connector.effects(), 1);
    // RequestLease is move-consumed by complete_request (not Clone) — a second
    // completion for the same admission is impossible at compile time.
}

#[test]
fn backpressure_frees_on_complete_and_reserves_a_slot() {
    let mut connector = negotiated();

    let lease_a = lease_for(&mut connector, &spec());
    let lease_b = lease_for(&mut connector, &spec());
    assert_eq!(connector.in_flight(), 2);

    // Completion of a lease frees the slot.
    let _ = connector.complete_request(lease_a, &allow_verdict(0, None));
    assert_eq!(connector.in_flight(), 1);
    assert_eq!(connector.effects(), 1);

    // A fourth attempt admits — with the correctly next id.
    let lease_c = lease_for(&mut connector, &spec());
    assert_eq!(lease_c.id(), 2);
    assert_eq!(connector.in_flight(), 2);

    // Completing a lease with a denial frees the slot too.
    let _ = connector.complete_request(lease_b, &deny_verdict(1, None));
    assert_eq!(connector.in_flight(), 1);
    let _ = connector.complete_request(lease_c, &allow_verdict(2, None));
    assert_eq!(connector.in_flight(), 0);
    assert_eq!(connector.effects(), 2);
}

#[test]
fn audit_is_redacted_and_does_not_leak_request_material() {
    let mut connector = negotiated();
    let lease = lease_for(&mut connector, &spec());
    let id = lease.id();
    let audit = match connector.complete_request(lease, &allow_verdict(id, Some("ok"))) {
        RequestOutcome::Allowed { audit } => audit,
        other => panic!("expected allow, got {other:?}"),
    };

    assert_eq!(
        audit.redacted_summary(),
        expected_audit_summary(
            0,
            Decision::Allow,
            DenyClass::Permitted,
            Some("ok"),
            Outcome::Dispatched,
        )
    );

    let summary = audit.redacted_summary();
    assert!(!summary.contains("secret"));
    assert!(!summary.contains("payload"));
    assert!(!summary.contains("credential"));
}
