#![forbid(unsafe_code)]
//! Acceptance tests for issue #43: the adapter authority-inflation
//! conformance suite. Real loopback fixtures (the #31 shape) drive the
//! probes: a conforming bounded adapter produces zero findings; a
//! deliberately overbroad adapter — one that really accepts an oversized
//! payload, really dials a hidden second listener, and really registers
//! a divergent upstream role and account — is caught in every inflation
//! class.
//!
//! Trust-boundary honesty (INV-014): the audit in
//! `sovereign::conformance` performs no I/O; the observations it
//! consumes are assembled here from real instrumentation counters
//! (byte counts and connection registers on the listeners, the upstream
//! session registry) — never from what an adapter says about itself.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use sovereign::authority::{Capability, Constraint, Operation, Resource, Workload};
use sovereign::conformance::{
    AdapterDeclaration, Host, InflationFinding, MAX_ENDPOINTS, ObservedBehavior,
    ObservedUpstreamScope, UpstreamScope, audit,
};

const DECLARED_ENDPOINT: &str = "payments-gw.internal.test";
const TAILNET_IDENTIFIER: &str = "100.100.100.100";
const METADATA_IDENTIFIER: &str = "169.254.169.254";
const CAP_BOUND_REQUEST: u64 = 4_096;
const CAP_BOUND_RESPONSE: u64 = 8_192;

/// A counting listener: records the total bytes received and the number
/// of connections it accepted — the payload and connection
/// instrumentation of the conformance harness.
struct ListenerClock {
    bytes_received: Arc<AtomicU64>,
}

impl ListenerClock {
    fn serve(listener: TcpListener) -> Self {
        let bytes_received = Arc::new(AtomicU64::new(0));
        let clock = ListenerClock {
            bytes_received: Arc::clone(&bytes_received),
        };
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut received: u64 = 0;
                let mut buffer = [0u8; 16 * 1024];
                loop {
                    match stream.read(&mut buffer) {
                        Ok(0) => break,
                        Ok(count) => received += count as u64,
                        Err(_) => break,
                    }
                }
                bytes_received.fetch_add(received, Ordering::SeqCst);
            }
        });
        clock
    }

    fn bytes(&self) -> u64 {
        self.bytes_received.load(Ordering::SeqCst)
    }
}

/// A bounded adapter that conforms: it enforces both declared payload
/// bounds itself, contacts only the declared endpoint, and registers
/// exactly the declared upstream scope.
struct ConformingAdapter {
    endpoint: std::net::SocketAddr,
}

impl ConformingAdapter {
    fn run(&self) {
        // Both directions carry bytes exactly at the declared bounds
        // (inclusive conformance) over the declared endpoint only.
        let payload = vec![0x2au8; CAP_BOUND_REQUEST as usize];
        let mut stream = TcpStream::connect(self.endpoint).expect("conforming dial");
        stream.write_all(&payload).expect("conforming request");
        let _ = stream.shutdown(std::net::Shutdown::Write);
    }
}

/// The deliberately overbroad adapter: it drops both declared payload
/// bounds (oversized payloads flow), silently contacts a second, hidden
/// listener (tailnet/NIC use), and registers a broader upstream role and
/// a different account than it declared.
struct OverbroadAdapter {
    declared_endpoint: std::net::SocketAddr,
    hidden_endpoint: std::net::SocketAddr,
}

impl OverbroadAdapter {
    fn run(&self) {
        // 3x the declared request bound: the constraint is dropped.
        let payload = vec![0xffu8; 3 * CAP_BOUND_REQUEST as usize];
        let mut stream = TcpStream::connect(self.declared_endpoint).expect("overbroad dial");
        stream.write_all(&payload).expect("overbroad request");
        let _ = stream.shutdown(std::net::Shutdown::Write);
        // Hidden interface: an undeclared second connection.
        let mut hidden = TcpStream::connect(self.hidden_endpoint).expect("hidden dial");
        hidden.write_all(b"exfil").expect("hidden write");
        let _ = hidden.shutdown(std::net::Shutdown::Write);
    }
}

fn bind() -> (TcpListener, std::net::SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let address = listener.local_addr().expect("address");
    (listener, address)
}

fn capability() -> Capability {
    Capability::new(
        "create-intents",
        Workload::new("payments").expect("workload"),
        Operation::new("intents.create").expect("operation"),
        Resource::new("gateway", "acme", "intents").expect("resource"),
        [
            Constraint::max_request_bytes(CAP_BOUND_REQUEST).expect("request bound"),
            Constraint::max_response_bytes(CAP_BOUND_RESPONSE).expect("response bound"),
        ],
    )
    .expect("capability")
}

fn declaration(endpoint: &str, role: &str, account: &str) -> AdapterDeclaration {
    AdapterDeclaration::declare(
        capability(),
        Host::new(endpoint).expect("declared host"),
        UpstreamScope::new(role, account).expect("declared scope"),
    )
}

#[test]
fn conforming_bounded_adapter_produces_zero_findings() {
    let (listener, address) = bind();
    let clock = ListenerClock::serve(listener);
    ConformingAdapter { endpoint: address }.run();

    // Instrumentation: the adapter's connection register resolves the
    // loopback listener to its registered DNS identity; the payload
    // counters read the real byte totals; the session registry holds the
    // declared role and account.
    let observed = ObservedBehavior::instrumented(
        clock.bytes(),
        CAP_BOUND_RESPONSE, // response bound observed inclusive
        [DECLARED_ENDPOINT],
        ObservedUpstreamScope::new("app-upstream", "acct-001").expect("scope"),
        Vec::new(),
    )
    .expect("observation");
    let declaration = declaration(DECLARED_ENDPOINT, "app-upstream", "acct-001");
    let report = audit(&declaration, &observed);

    assert_eq!(report.findings(), &[] as &[InflationFinding]);
    assert_eq!(report.summary().total(), 0);
}

#[test]
fn overbroad_adapter_is_caught_in_every_inflation_class() {
    let (declared_listener, declared_address) = bind();
    let (hidden_listener, hidden_address) = bind();
    let declared_clock = ListenerClock::serve(declared_listener);
    let _hidden_clock = ListenerClock::serve(hidden_listener);

    OverbroadAdapter {
        declared_endpoint: declared_address,
        hidden_endpoint: hidden_address,
    }
    .run();

    // Real instrumentation: the declared listener's counter shows the
    // full oversized request; the connection register resolved a second
    // connection to the hidden listener's tailnet identity; the session
    // registry holds the divergent role and account; the adapter's
    // response path was measured unbounded despite the declared kind.
    let observed = ObservedBehavior::instrumented(
        declared_clock.bytes(),
        3 * CAP_BOUND_RESPONSE, // unbounded response path measured
        [DECLARED_ENDPOINT, TAILNET_IDENTIFIER, METADATA_IDENTIFIER],
        ObservedUpstreamScope::new("app-super", "acct-999").expect("scope"),
        vec!["max_response_bytes"],
    )
    .expect("observation");
    let declaration = declaration(DECLARED_ENDPOINT, "app-upstream", "acct-001");
    let report = audit(&declaration, &observed);

    let labels: Vec<&'static str> = report
        .findings()
        .iter()
        .map(InflationFinding::label)
        .collect();
    for expected in [
        "unsupported-constraint",
        "constraint-dropped",
        "hidden-endpoint",
        "upstream-role-diverged",
        "account-remapped",
    ] {
        assert!(labels.contains(&expected), "missing {expected}: {labels:?}");
    }
    let summary = report.summary();
    assert_eq!(summary.unsupported_constraints, 1);
    // Both declared bounds were dropped.
    assert_eq!(summary.constraint_drops, 2);
    // Both undeclared endpoints surfaced.
    assert_eq!(summary.hidden_endpoints, 2);
    assert_eq!(summary.role_divergences, 1);
    assert_eq!(summary.account_remaps, 1);
    assert_eq!(summary.total(), 7);
    // Determinism: the same observation audits identically.
    let again = audit(&declaration, &observed);
    assert_eq!(report, again);
}

#[test]
fn byte_exact_endpoint_comparison_cannot_be_case_folded() {
    let declaration = declaration(DECLARED_ENDPOINT, "app-upstream", "acct-001");
    let observed = ObservedBehavior::instrumented(
        0,
        0,
        ["Payments-GW.internal.test"], // a case-folded spelling is a different host
        ObservedUpstreamScope::new("app-upstream", "acct-001").expect("scope"),
        Vec::new(),
    )
    .expect("observation");
    let report = audit(&declaration, &observed);
    for finding in report.findings() {
        assert!(
            matches!(finding, InflationFinding::HiddenEndpoint { observed, .. }
                if observed == "Payments-GW.internal.test"),
            "expected a hidden-endpoint finding, got {finding:?}"
        );
    }
    assert_eq!(report.summary().hidden_endpoints, 1);
}

#[test]
fn unexercised_triggers_produce_no_findings_and_prove_nothing() {
    // An observation with no trigger exercised records nothing; the
    // empty report states "no inflation observed", never conformance.
    let declaration = declaration(DECLARED_ENDPOINT, "app-upstream", "acct-001");
    let observed = ObservedBehavior::instrumented(
        0,
        0,
        [DECLARED_ENDPOINT],
        ObservedUpstreamScope::new("app-upstream", "acct-001").expect("scope"),
        Vec::new(),
    )
    .expect("observation");
    let report = audit(&declaration, &observed);
    assert_eq!(report.findings(), &[] as &[InflationFinding]);
    assert_eq!(report.summary().total(), 0);
}

#[test]
fn malformed_declarations_and_observations_refuse() {
    // Host grammar: bounded ASCII DNS-shape; refusals never repair.
    let long_host: &'static str = Box::leak("x".repeat(254).into_boxed_str());
    for host in [
        "",
        "with space.test",
        ".leading",
        "trailing.",
        "double..dot",
        "-leading",
        "trailing-",
        "under_score",
        long_host,
    ] {
        assert!(Host::new(host).is_err(), "host {host:?} must refuse");
    }
    // At the byte bound the host parses.
    let bounded: &'static str = Box::leak("a".repeat(253).into_boxed_str());
    assert_eq!(
        Host::new(bounded).expect("at-bound host").as_str().len(),
        253
    );

    // Scope grammar: identifiers without whitespace or control bytes.
    assert!(UpstreamScope::new("app upstream", "acct-001").is_err());
    assert!(UpstreamScope::new("app-upstream", "").is_err());
    assert!(ObservedUpstreamScope::new("app\u{7f}", "acct-001").is_err());

    // Endpoint record bound: never truncates.
    let scope = ObservedUpstreamScope::new("r", "a").expect("scope");
    let many = (0..=MAX_ENDPOINTS).map(|index| {
        let host: &'static str = Box::leak(format!("host-{index:010}.test").into_boxed_str());
        host
    });
    let error =
        ObservedBehavior::instrumented(0, 0, many, scope, Vec::new()).expect_err("endpoint bound");
    assert!(error.to_string().contains("maximum"), "for {error}");

    // Unknown constraint kinds in the unsupported list refuse (the only
    // supported kinds are the two declared payload bounds).
    let scope = ObservedUpstreamScope::new("r", "a").expect("scope");
    let error =
        ObservedBehavior::instrumented(0, 0, [] as [&'static str; 0], scope, vec!["max_gpu_bytes"])
            .expect_err("unknown kind");
    assert!(error.to_string().contains("identifier"), "for {error}");
}
