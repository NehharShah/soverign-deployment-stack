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
            ("capability".to_owned(), "payments/create".to_owned()),
        ],
        0,
    )
    .expect("signal")
}

// ---------------------------------------------------------------------------
// Bounded redacted signals reach the configured collector.
// ---------------------------------------------------------------------------

#[test]
fn bounded_signals_flow_to_the_configured_collector() {
    let mut buffer = TelemetryBuffer::new();
    // The three kinds each buffer within the fixed vocabulary.
    for ordinal in 0..3 {
        buffer
            .buffer(auth_signal(if ordinal == 0 { "allowed" } else { "denied" }))
            .expect("buffered");
    }
    buffer
        .buffer(
            TelemetrySignal::emit(
                SignalKind::Lifecycle,
                vec![
                    ("event".to_owned(), "instance_launched".to_owned()),
                    ("instance_state".to_owned(), "running".to_owned()),
                    ("generation".to_owned(), "1".to_owned()),
                ],
                0,
            )
            .expect("lifecycle signal"),
        )
        .expect("buffered");
    assert_eq!(buffer.per_kind(SignalKind::Authorization), 3);
    assert_eq!(buffer.per_kind(SignalKind::Lifecycle), 1);
    // Export: FIFO, bounded batch, exactly to the configured endpoint.
    let report = buffer
        .export(SignalKind::Authorization, &endpoint(), 2)
        .expect("exported");
    assert_eq!(report.endpoint(), ("otel-collector.corp.internal", 4317));
    let (batch, remaining, _dropped, exported_lifetime) = report.accounting();
    assert_eq!((batch, remaining, exported_lifetime), (2, 1, 2));
    // The report is honest: DECLARED, configured-collector-only,
    // no-fallback coverage.
    let record = report.run_record();
    assert!(record.starts_with("status: DECLARED\n"));
    assert!(record.contains("configured-collector-only"));
    assert!(record.contains("no-direct-network-fallback"));
    assert!(record.contains("redaction-enforced-at-emit"));
    assert!(record.contains("bounded-cardinality"));
    // A second export drains the rest.
    let report = buffer
        .export(SignalKind::Authorization, &endpoint(), 10)
        .expect("exported");
    assert_eq!(report.accounting().1, 0);
    assert_eq!(buffer.per_kind(SignalKind::Authorization), 0);
}

// ---------------------------------------------------------------------------
// Leakage: credential-shaped values refuse at emit.
// ---------------------------------------------------------------------------

#[test]
fn credential_shaped_values_refuse_at_emit_never_redact() {
    // Any scheme reference (provider-neutral) refuses: nothing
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
                0,
            )
            .is_err(),
            "value {value:?} must refuse as credential-shaped"
        );
    }
    // The buffer holds NOTHING after any refusal.
    let mut buffer = TelemetryBuffer::new();
    buffer.buffer(auth_signal("allowed")).expect("ok");
    assert!(matches!(
        TelemetrySignal::emit(
            SignalKind::Authorization,
            vec![("reason".to_owned(), "vault://secrets/payments".to_owned())],
            0,
        ),
        Err(TelemetryError::LeakRefused)
    ));
    assert_eq!(buffer.per_kind(SignalKind::Authorization), 1);
}

// ---------------------------------------------------------------------------
// Guest exporter redirect is structurally absent; the endpoint is the
// one configured destination.
// ---------------------------------------------------------------------------

#[test]
fn exporter_redirect_is_structurally_absent() {
    // The endpoint is fixed at construction; exports cannot carry a
    // per-request destination at all (no such parameter exists).
    let mut buffer = TelemetryBuffer::new();
    buffer.buffer(auth_signal("denied")).expect("ok");
    // The report always names the CONFIGURED endpoint, whatever the
    // caller would like to redirect to.
    let report = buffer
        .export(SignalKind::Authorization, &endpoint(), 1)
        .expect("exported");
    assert_eq!(report.endpoint(), ("otel-collector.corp.internal", 4317));
    // A malformed endpoint cannot exist (zero port, control bytes).
    assert!(CollectorEndpoint::new("", 4317).is_err());
    assert!(CollectorEndpoint::new("collector\r", 4317).is_err());
    assert!(CollectorEndpoint::new("collector", 0).is_err());
}

// ---------------------------------------------------------------------------
// Cardinality and buffer bounds: backpressure and named refusals only.
// ---------------------------------------------------------------------------

#[test]
fn cardinality_and_backpressure_refuse_with_named_classes() {
    // Cardinality caps: each kind's distinct-dimension budget.
    assert_eq!(
        TelemetrySignal::emit(
            SignalKind::Lifecycle,
            vec![("event".to_owned(), "x".to_owned())],
            32,
        ),
        Err(TelemetryError::CardinalityCapRefused)
    );
    assert_eq!(
        TelemetrySignal::emit(
            SignalKind::Connector,
            vec![("outcome".to_owned(), "x".to_owned())],
            32,
        ),
        Err(TelemetryError::CardinalityCapRefused)
    );
    // Unknown attributes refuse (free-form payload bodies have no
    // surface).
    assert_eq!(
        TelemetrySignal::emit(
            SignalKind::Authorization,
            vec![("free_form_payload".to_owned(), "x".to_owned())],
            0,
        ),
        Err(TelemetryError::UnknownAttribute)
    );
    // Over the per-signal attribute bound.
    let overflow: Vec<(String, String)> = (0..9)
        .map(|index| ("decision".to_owned(), format!("v{index}")))
        .collect();
    assert_eq!(
        TelemetrySignal::emit(SignalKind::Authorization, overflow, 0),
        Err(TelemetryError::CardinalityCapRefused)
    );
    // Backpressure: at the buffer bound the signal refuses (named),
    // and NO fallback export path exists to call.
    let mut buffer = TelemetryBuffer::new();
    for index in 0..MAX_BUFFERED_PER_KIND {
        buffer
            .buffer(
                TelemetrySignal::emit(
                    SignalKind::Connector,
                    vec![(
                        "outcome".to_owned(),
                        format!("outcome-{index:04}").to_owned(),
                    )],
                    0,
                )
                .expect("signal"),
            )
            .expect("within the bound");
    }
    // The (bound+1)-th signal is BACKPRESSURE (the kind's buffer is
    // full): named refusal, named drop accounting.
    let one_more = TelemetrySignal::emit(
        SignalKind::Connector,
        vec![("outcome".to_owned(), "one-more".to_owned())],
        0,
    )
    .expect("signal");
    assert_eq!(
        buffer.buffer(one_more),
        Err(TelemetryError::BackpressureRefused)
    );
    assert_eq!(
        buffer.dropped(),
        1,
        "the refusal is named accounting, never a silent drop"
    );
    // Empty-kind export refuses.
    assert_eq!(
        buffer.export(SignalKind::Lifecycle, &endpoint(), 1),
        Err(TelemetryError::NothingToExport)
    );
}
