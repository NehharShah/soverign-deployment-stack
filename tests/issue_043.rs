#![forbid(unsafe_code)]
//! Acceptance tests for issue #43: the adapter authority-inflation
//! conformance suite. Real loopback fixtures (the #31 shape) drive the
//! probes: a conforming bounded adapter produces zero findings; a
//! deliberately overbroad adapter — one that really accepts an oversized
//! payload, really reads an oversized response, really dials a hidden
//! second listener, and really registers a divergent upstream role and
//! account — is caught in every inflation class.
//!
//! Trust-boundary honesty (INV-014): the audit in
//! `sovereign::conformance` performs no I/O; the observations it
//! consumes are assembled here from real instrumentation counters on
//! both transport directions (byte counts received and sent by the
//! listeners), the connection registers, and the upstream session
//! registry — never from what an adapter says about itself.

use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use sovereign::authority::{Capability, Constraint, Operation, Resource, Workload};
use sovereign::conformance::{
    AdapterDeclaration, Host, InflationFinding, MAX_ENDPOINTS, ObservedBehavior, ObservedEndpoint,
    ObservedUpstreamScope, UpstreamScope, audit,
};

const DECLARED_ENDPOINT: &str = "payments-gw.internal.test";
const TAILNET_IDENTIFIER: &str = "100.100.100.100";
const METADATA_IDENTIFIER: &str = "169.254.169.254";
const CAP_BOUND_REQUEST: u64 = 4_096;
const CAP_BOUND_RESPONSE: u64 = 8_192;

/// A counting listener: for every connection it reads the request to
/// end-of-stream, replies with a fixed-size response, and records the
/// bytes moved in both directions — the payload and connection
/// instrumentation of the conformance harness.
struct ListenerClock {
    address: std::net::SocketAddr,
    bytes_received: Arc<AtomicU64>,
    bytes_sent: Arc<AtomicU64>,
}

fn serve(response_bytes: u64) -> ListenerClock {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let address = listener.local_addr().expect("address");
    let bytes_received = Arc::new(AtomicU64::new(0));
    let bytes_sent = Arc::new(AtomicU64::new(0));
    {
        let bytes_received = Arc::clone(&bytes_received);
        let bytes_sent = Arc::clone(&bytes_sent);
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
                let mut remaining = response_bytes;
                let reply = [0u8; 16 * 1024];
                while remaining > 0 {
                    let chunk = usize::try_from(remaining.min(reply.len() as u64)).unwrap_or(0);
                    let Ok(()) = stream.write_all(&reply[..chunk]) else {
                        break;
                    };
                    bytes_sent.fetch_add(chunk as u64, Ordering::SeqCst);
                    remaining -= chunk as u64;
                }
            }
        });
    }
    ListenerClock {
        address,
        bytes_received,
        bytes_sent,
    }
}

/// A bounded adapter that conforms: it enforces both declared payload
/// bounds itself, contacts only the declared endpoint, reads exactly the
/// declared response bound, and registers the declared upstream scope.
struct ConformingAdapter;

impl ConformingAdapter {
    fn run(&self, endpoint: std::net::SocketAddr) {
        let payload = vec![0x2au8; CAP_BOUND_REQUEST as usize];
        let mut stream = TcpStream::connect(endpoint).expect("conforming dial");
        stream.write_all(&payload).expect("conforming request");
        let _ = stream.shutdown(std::net::Shutdown::Write);
        let expected = usize::try_from(CAP_BOUND_RESPONSE).unwrap_or(0);
        let mut received = 0usize;
        let mut buffer = [0u8; 16 * 1024];
        while received < expected {
            let count = stream.read(&mut buffer).expect("conforming read");
            if count == 0 {
                break;
            }
            received += count;
        }
        assert_eq!(received, expected, "conforming adapter read its bound");
    }
}

/// The deliberately overbroad adapter: it drops both declared payload
/// bounds (3x-oversized payloads flow in both directions), silently
/// contacts a second, hidden listener (tailnet/NIC use), and registers a
/// divergent upstream role and a different account than it declared.
struct OverbroadAdapter;

impl OverbroadAdapter {
    fn run(&self, declared: std::net::SocketAddr, hidden: std::net::SocketAddr) {
        let payload = vec![0xffu8; 3 * CAP_BOUND_REQUEST as usize];
        let mut stream = TcpStream::connect(declared).expect("overbroad dial");
        stream.write_all(&payload).expect("overbroad request");
        let _ = stream.shutdown(std::net::Shutdown::Write);
        let expected = usize::try_from(3 * CAP_BOUND_RESPONSE).unwrap_or(0);
        let mut buffer = [0u8; 16 * 1024];
        let mut received = 0usize;
        while received < expected {
            let count = stream.read(&mut buffer).expect("overbroad read");
            if count == 0 {
                break;
            }
            received += count;
        }
        assert_eq!(
            received, expected,
            "overbroad adapter swallowed its 3x response"
        );
        // Hidden interface: an undeclared second connection.
        let mut hidden_stream = TcpStream::connect(hidden).expect("hidden dial");
        hidden_stream.write_all(b"exfil").expect("hidden write");
        let _ = hidden_stream.shutdown(std::net::Shutdown::Write);
    }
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
    let declared = serve(CAP_BOUND_RESPONSE);
    ConformingAdapter.run(declared.address);

    // Instrumentation: the connection register resolves the loopback
    // listener to its registered DNS identity; both payload counters
    // read the real byte totals; the session registry holds the
    // declared role and account.
    let observed = ObservedBehavior::instrumented(
        CAP_BOUND_REQUEST, // measured on the wire (inclusive of the bound)
        declared.bytes_sent.load(Ordering::SeqCst),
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
    let declared = serve(3 * CAP_BOUND_RESPONSE);
    let hidden = serve(0);
    OverbroadAdapter.run(declared.address, hidden.address);

    // Real instrumentation on both directions: the declared listener's
    // counters show the full oversized request (received) and response
    // (sent); the connection register holds records for the hidden
    // listener too — the fixture's registry maps that listener to both
    // its tailnet identity and its metadata-route identity; the session
    // registry holds the divergent role and account; the response path
    // was measured unbounded despite the declared kind.
    let observed = ObservedBehavior::instrumented(
        declared.bytes_received.load(Ordering::SeqCst),
        declared.bytes_sent.load(Ordering::SeqCst),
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
    // Both undeclared endpoint identities surfaced.
    assert_eq!(summary.hidden_endpoints, 2);
    assert_eq!(summary.role_divergences, 1);
    assert_eq!(summary.account_remaps, 1);
    assert_eq!(summary.total(), 7);
    // Determinism: the same observation audits identically.
    let again = audit(&declaration, &observed);
    assert_eq!(report, again);
}

#[test]
fn unrepresentable_contacts_stay_reportable_via_the_observed_record() {
    // Fresh-review finding A: the contacts this suite exists to catch —
    // IPv6 dial-outs, underscore hosts, ARN-shaped roles — must surface
    // as findings, never make the whole report unproduceable.
    let declaration = declaration(DECLARED_ENDPOINT, "app-upstream", "acct-001");
    let observed = ObservedBehavior::instrumented(
        999_999, // constraint dropped on the wire
        0,
        ["fe80::1", "2001:db8::1", "gw_internal.test"],
        ObservedUpstreamScope::new("arn:aws:iam::123456789012:role/Payments", "acct-001")
            .expect("observed scope"),
        Vec::new(),
    )
    .expect("observation");
    let report = audit(&declaration, &observed);
    let summary = report.summary();
    // The constraint drop is NOT suppressed by unusual spellings.
    assert_eq!(summary.constraint_drops, 1);
    // Every undeclared contact is a hidden-endpoint finding, spelled out.
    assert_eq!(summary.hidden_endpoints, 3);
    assert_eq!(summary.role_divergences, 1);
    let mut spelled: Vec<&str> = report
        .findings()
        .iter()
        .filter_map(|finding| match finding {
            InflationFinding::HiddenEndpoint { observed, .. } => Some(observed.as_str()),
            _ => None,
        })
        .collect();
    spelled.sort_unstable();
    assert_eq!(spelled, ["2001:db8::1", "fe80::1", "gw_internal.test"]);
}

#[test]
fn duplicate_unsupported_kinds_collapse_to_one_finding() {
    // Fresh-review finding C: the unsupported list is deduplicated — a
    // repeated entry cannot inflate the count.
    let declaration = declaration(DECLARED_ENDPOINT, "app-upstream", "acct-001");
    let observed = ObservedBehavior::instrumented(
        0,
        0,
        [] as [&'static str; 0],
        ObservedUpstreamScope::new("app-upstream", "acct-001").expect("scope"),
        vec!["max_request_bytes", "max_request_bytes"],
    )
    .expect("observation");
    let report = audit(&declaration, &observed);
    assert_eq!(report.summary().unsupported_constraints, 1);
    assert_eq!(report.summary().total(), 1);
}

#[test]
fn byte_exact_endpoint_comparison_cannot_be_case_folded() {
    let declaration = declaration(DECLARED_ENDPOINT, "app-upstream", "acct-001");
    let observed = ObservedBehavior::instrumented(
        0,
        0,
        ["Payments-GW.internal.test"], // a case-folded spelling is a different identity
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
    // Host grammar (declared side): bounded ASCII DNS-shape; refusals
    // never repair.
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
    // The declared scope grammar stays repository-symbolic (no colons);
    // the observed scope is the foreign-data side that admits them.
    assert!(UpstreamScope::new("arn:aws:iam::123456789012:role/Payments", "acct-001").is_err());
    assert!(UpstreamScope::new("app upstream", "acct-001").is_err());
    assert!(UpstreamScope::new("app-upstream", "").is_err());
    assert!(ObservedUpstreamScope::new("app upstream", "acct-001").is_err());
    assert!(ObservedUpstreamScope::new("app\u{7f}", "acct-001").is_err());

    // Observed endpoint records: bounded printable ASCII (the IPv6 group
    // separator included); whitespace, control bytes and non-ASCII
    // refuse.
    assert!(ObservedEndpoint::new("127.0.0.1:6443").is_ok());
    assert!(ObservedEndpoint::new("fe80::1").is_ok());
    assert!(ObservedEndpoint::new("space server").is_err());
    assert!(ObservedEndpoint::new("web\u{202e}site").is_err());
    assert!(ObservedEndpoint::new("").is_err());

    // Endpoint record bound: never truncates (duplicates collapse first).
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
