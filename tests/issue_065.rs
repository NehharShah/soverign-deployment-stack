#![forbid(unsafe_code)]
//! Acceptance tests for issue #66 / work item 065: OTLP structured
//! telemetry — bounded redacted authorization/lifecycle/connector
//! signals to ONE configured collector; secret/payload leakage, guest
//! exporter redirect, unbounded cardinality and unsafe sink-failure
//! fallback all rejected.

use sovereign::telemetry::{
    CollectorEndpoint, MAX_BUFFERED_PER_KIND, SignalKind, TelemetryBuffer, TelemetryError,
    TelemetrySignal,
};

fn endpoint() -> CollectorEndpoint {
    CollectorEndpoint::new("otel-collector.corp.internal", 4317).expect("endpoint")
}

fn auth_signal(decision: &str) -> TelemetrySignal {
    TelemetrySignal::emit(
        SignalKind::Authorization,
        vec![
            ("decision".to_owned(), decision.to_owned()),
            ("principal".to_owned(), "payments".to_owned()),
        ],
    )
    .expect("signal")
}

// ---------------------------------------------------------------------------
// Bounded signals flow to the ONE bound collector (lifetime cardinality
// ledger enforced at buffer time).
// ---------------------------------------------------------------------------

#[test]
fn bounded_signals_flow_to_the_configured_collector() {
    let mut buffer = TelemetryBuffer::with_collector(endpoint());
    buffer.buffer(auth_signal("allowed")).expect("buffered");
    buffer.buffer(auth_signal("denied")).expect("buffered");
    buffer
        .buffer(
            TelemetrySignal::emit(
                SignalKind::Lifecycle,
                vec![
                    ("event".to_owned(), "instance_launched".to_owned()),
                    ("instance_state".to_owned(), "running".to_owned()),
                    ("generation".to_owned(), "1".to_owned()),
                ],
            )
            .expect("lifecycle signal"),
        )
        .expect("buffered");
    assert_eq!(buffer.per_kind(SignalKind::Authorization), 2);
    assert_eq!(buffer.per_kind(SignalKind::Lifecycle), 1);
    // Export: FIFO, bounded batch, exactly to the BOUND endpoint — no
    // per-call destination parameter exists at all.
    let report = buffer
        .export(SignalKind::Authorization, 2)
        .expect("exported");
    assert_eq!(report.endpoint(), ("otel-collector.corp.internal", 4317));
    let (batch, remaining, _dropped, exported_lifetime) = report.accounting();
    assert_eq!((batch, remaining, exported_lifetime), (2, 0, 2));
    // The record is honest: DECLARED, configured-collector-only,
    // no-fallback coverage, and the cardinality claim is the
    // LIFETIME-BOUNDED one (layer-enforced, no caller attestation).
    let record = report.run_record();
    assert!(record.starts_with("status: DECLARED\n"));
    assert!(record.contains("configured-collector-only"));
    assert!(record.contains("no-direct-network-fallback"));
    assert!(record.contains("redaction-enforced-at-emit"));
    assert!(record.contains("lifetime-bounded-cardinality"));
    // A zero batch refuses (an empty DECLARED record is odd accounting).
    buffer.buffer(auth_signal("denied")).expect("ok");
    assert_eq!(
        buffer.export(SignalKind::Authorization, 0),
        Err(TelemetryError::MalformedSignal)
    );
    // The collector is bound ONCE: a second endpoint is irrelevant —
    // exports never take one.
    assert_eq!(buffer.collector(), Some(&endpoint()));
}

// ---------------------------------------------------------------------------
// Leakage: credential-shaped values refuse at emit; the honest limits.
// ---------------------------------------------------------------------------

#[test]
fn credential_shaped_values_refuse_at_emit_never_redact() {
    // Any scheme reference or colon-shaped form refuses: nothing
    // sensitive enters the buffer, even redacted.
    for value in [
        "vault://secrets/payments",
        "https://collector.example/x",
        "file:///etc/shadow",
        "s3://bucket/path",
        "KV_PASSWORD:hunter2",
        "aws-key:key",
    ] {
        assert!(
            TelemetrySignal::emit(
                SignalKind::Authorization,
                vec![("decision".to_owned(), value.to_owned())],
            )
            .is_err(),
            "value {value:?} must refuse as credential-shaped"
        );
    }
    // LIMIT (the fresh-review MEDIUM): colon-free printable payloads
    // under a VALID attribute name (e.g. long base64) are NOT
    // structurally refused — values are bounded printable text and
    // attributes carry summaries, not payloads; the emit producer is
    // host code, and this layer is defense-in-depth, not a payload
    // firewall.
    let printable_payload = TelemetrySignal::emit(
        SignalKind::Authorization,
        vec![("reason".to_owned(), "eyJhbGciOi".to_owned())],
    );
    assert!(
        printable_payload.is_ok(),
        "bounded printable is accepted by design"
    );
    // Multi-byte content (including the full-width colon) refuses in
    // full.
    assert!(
        TelemetrySignal::emit(
            SignalKind::Authorization,
            vec![("decision".to_owned(), "全角：colon".to_owned())],
        )
        .is_err()
    );
}

// ---------------------------------------------------------------------------
// Exporter redirect is structurally absent.
// ---------------------------------------------------------------------------

#[test]
fn exporter_redirect_is_structurally_absent() {
    // The endpoint is BOUND ONCE at buffer construction: exports take
    // no per-call destination parameter (none exists), so an in-process
    // redirect to a second constructed endpoint cannot be expressed
    // through the buffer.
    let mut buffer = TelemetryBuffer::with_collector(endpoint());
    buffer.buffer(auth_signal("denied")).expect("ok");
    let second = CollectorEndpoint::new("attacker.example", 4444).expect("second type value");
    let _ = second; // constructible as a VALUE, but never bindable to this buffer
    let report = buffer
        .export(SignalKind::Authorization, 1)
        .expect("exported");
    // The report names the BOUND endpoint.
    assert_eq!(report.endpoint(), ("otel-collector.corp.internal", 4317));
    // A malformed endpoint cannot exist (zero port, control bytes).
    assert!(CollectorEndpoint::new("", 4317).is_err());
    assert!(CollectorEndpoint::new("collector\r", 4317).is_err());
    assert!(CollectorEndpoint::new("collector", 0).is_err());
    // An unbound buffer refuses to export at all.
    let mut unbound = TelemetryBuffer::new();
    unbound.buffer(auth_signal("denied")).expect("ok");
    assert_eq!(
        unbound.export(SignalKind::Authorization, 1),
        Err(TelemetryError::MalformedSignal)
    );
}

// ---------------------------------------------------------------------------
// Lifetime cardinality and buffer bounds: layer-enforced.
// ---------------------------------------------------------------------------

#[test]
fn cardinality_is_layer_enforced_at_buffer_time() {
    let mut buffer = TelemetryBuffer::with_collector(endpoint());
    let budget = 32_usize; // the lifecycle dimension budget
    // Fill exactly the ENTIRE lifetime dimension space with distinctly
    // valued signals.
    for index in 0..budget {
        buffer
            .buffer(
                TelemetrySignal::emit(
                    SignalKind::Lifecycle,
                    vec![("event".to_owned(), format!("event-{index:04}"))],
                )
                .expect("signal"),
            )
            .expect("within the budget");
    }
    assert_eq!(buffer.dimensions_per_kind(SignalKind::Lifecycle), budget);
    // One MORE distinct tuple refuses at BUFFER time — no caller
    // attestation can push the dimension space past its bound (the
    // fresh-review HIGH: the cap was advisory against a
    // caller-supplied count).
    assert_eq!(
        buffer.buffer(
            TelemetrySignal::emit(
                SignalKind::Lifecycle,
                vec![("event".to_owned(), "one-more-distinct".to_owned())],
            )
            .expect("signal"),
        ),
        Err(TelemetryError::CardinalityCapRefused)
    );
    // A repeated (already-known) tuple still buffers — cardinality is
    // about DISTINCT tuples, not traffic.
    buffer
        .buffer(
            TelemetrySignal::emit(
                SignalKind::Lifecycle,
                vec![("event".to_owned(), "event-0000".to_owned())],
            )
            .expect("signal"),
        )
        .expect("known tuple");
    // Unknown attributes refuse (free-form payload bodies have no
    // surface).
    assert_eq!(
        TelemetrySignal::emit(
            SignalKind::Authorization,
            vec![("free_form_payload".to_owned(), "x".to_owned())],
        ),
        Err(TelemetryError::UnknownAttribute)
    );
    // Over the per-signal attribute bound.
    let overflow: Vec<(String, String)> = (0..9)
        .map(|index| ("decision".to_owned(), format!("v{index}")))
        .collect();
    assert_eq!(
        TelemetrySignal::emit(SignalKind::Authorization, overflow),
        Err(TelemetryError::MalformedSignal)
    );
}

#[test]
fn backpressure_refuses_with_named_accounting() {
    let mut buffer = TelemetryBuffer::with_collector(endpoint());
    // Repeated tuples keep the LIFETIME dimension ledger at one entry,
    // so this isolates the FIFO bound: 128 identical-tuple signals
    // buffer, then the buffer is full.
    for _index in 0..MAX_BUFFERED_PER_KIND {
        buffer
            .buffer(
                TelemetrySignal::emit(
                    SignalKind::Connector,
                    vec![
                        ("outcome".to_owned(), "blocked".to_owned()),
                        ("reason".to_owned(), "r".to_owned()),
                    ],
                )
                .expect("signal"),
            )
            .expect("within the bound");
    }
    assert_eq!(
        buffer.per_kind(SignalKind::Connector),
        MAX_BUFFERED_PER_KIND
    );
    // The bound+1-th signal hits BACKPRESSURE (the buffer is full) with
    // named drop accounting.
    buffer
        .buffer(
            TelemetrySignal::emit(
                SignalKind::Connector,
                vec![("outcome".to_owned(), "blocked".to_owned())],
            )
            .expect("signal"),
        )
        .expect_err("the buffer is full");
    assert_eq!(
        buffer.dropped(),
        1,
        "the refusal is named accounting, never a silent drop"
    );
    // Empty-kind export refuses.
    assert_eq!(
        buffer.export(SignalKind::Lifecycle, 1),
        Err(TelemetryError::NothingToExport)
    );
}
