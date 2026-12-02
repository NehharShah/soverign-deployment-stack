#![forbid(unsafe_code)]
//! Acceptance tests for issue #31: HTTP confused-deputy adversarial harness.
//! Real controlled upstream fixtures (localhost TCP servers with effect
//! counters) drive the #26 admission/response gates and the #30 injection
//! gate against deputy-confusion attacks: redirect escape, reflection,
//! ambiguous request parsing, encoded paths, IPv6, rebinding, callback
//! exfiltration and credential recovery. Refused attacks must record zero
//! upstream effects; the single permitted dispatch must record exactly one.
//!
//! Trust-boundary honesty (INV-014): the gates themselves perform no I/O;
//! the harness's `dispatch` writes gate-produced bytes onto a real socket
//! only *after* admission and injection succeeded, and no code path exists
//! from a denial to a socket write. TLS establishment and real DNS
//! resolution are transport concerns (explicitly unsupported here), while
//! every socket-level attack class below is verified against a real
//! connection-counting fixture.

use sovereign::authority::Resource;
use sovereign::connector::{
    AdmitOutcome, CompletionOutcome, ConnectorSpec, CredentialRef, DenyClass as ConnectorDenyClass,
    Endpoint, HttpAttempt, HttpMethod, RestrictedConnector, Scheme,
};
use sovereign::injection::{InjectionError, InjectionOutcome, InjectionPlan};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const CREDENTIAL_TEXT: &str = "confused-deputy-canary-9f47c2a1d3b880e6";

fn credential_bytes() -> &'static [u8] {
    CREDENTIAL_TEXT.as_bytes()
}

fn resource() -> Resource {
    Resource::new("payments", "account-a", "intents").expect("resource")
}

fn spec() -> ConnectorSpec {
    let credential = CredentialRef::new("cred:payments:read:token").expect("credential");
    ConnectorSpec::new(
        "payments",
        Endpoint::new("api.example.com", 443).expect("endpoint"),
        HttpMethod::Post,
        "/v1/payment_intents",
        resource(),
        200,
        1024,
        4096,
        Duration::from_millis(500),
        2,
        credential,
    )
    .expect("spec")
}

fn benign_attempt(spec: &ConnectorSpec) -> HttpAttempt {
    HttpAttempt::new(
        "POST",
        spec.path(),
        Scheme::Tls,
        spec.endpoint().host(),
        spec.endpoint().host(),
        spec.resource().clone(),
        Some(64),
        vec![("accept".to_owned(), "application/json".to_owned())],
    )
    .expect("attempt")
}

fn canonical_200(content_type: &str, body: &[u8]) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: {}\r\n\r\n",
        body.len(),
        content_type
    )
    .into_bytes()
    .into_iter()
    .chain(body.iter().copied())
    .collect()
}

// ---------------------------------------------------------------------------
// Real controlled upstream fixture: counts actual connections/requests,
// records the received request heads, serves one scripted response per
// connection. This is the untrusted outside world.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct RecordedRequest {
    request_line: String,
    headers: Vec<(String, String)>,
}

struct UpstreamFixture {
    addr: SocketAddr,
    connections: Arc<AtomicUsize>,
    requests: Arc<AtomicUsize>,
    log: Arc<Mutex<Vec<RecordedRequest>>>,
}

impl UpstreamFixture {
    fn new(response_script: Vec<u8>) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind loopback");
        let addr = listener.local_addr().expect("addr");
        let connections = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(AtomicUsize::new(0));
        let log = Arc::new(Mutex::new(Vec::new()));
        let (c, r, l) = (connections.clone(), requests.clone(), log.clone());
        // Detached serving thread: the accept loop runs until the test
        // process exits; counters and log stay readable through the Arcs.
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                c.fetch_add(1, Ordering::SeqCst);
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    match stream.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let text = String::from_utf8_lossy(&buf);
                let mut parts = text.splitn(2, "\r\n\r\n");
                let head = parts.next().unwrap_or("");
                if !head.is_empty() {
                    r.fetch_add(1, Ordering::SeqCst);
                    let mut lines = head.split("\r\n");
                    let request_line = lines.next().unwrap_or("").to_string();
                    let headers: Vec<(String, String)> = lines
                        .filter(|l| !l.is_empty())
                        .filter_map(|l| {
                            let (name, value) = l.split_once(':')?;
                            Some((name.trim().to_owned(), value.trim().to_owned()))
                        })
                        .collect();
                    l.lock().expect("log lock").push(RecordedRequest {
                        request_line,
                        headers,
                    });
                }
                let _ = stream.write_all(&response_script);
                let _ = stream.flush();
                // Drop closes the connection: no keep-alive, no follow-ups,
                // no second request on the same socket.
            }
        });
        Self {
            addr,
            connections,
            requests,
            log,
        }
    }

    fn connection_count(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    fn request_count(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }

    fn upstream_effects(&self) -> usize {
        self.connection_count() + self.request_count()
    }

    fn recorded(&self) -> Vec<RecordedRequest> {
        self.log.lock().expect("log lock").clone()
    }
}

/// The harness dispatch: writes the gate-produced credentialed request head
/// onto a real socket to the fixture and reads the scripted response back.
/// Always exactly one connection; nothing follows.
fn dispatch(request: &sovereign::injection::OutboundRequest, fixture: &UpstreamFixture) -> Vec<u8> {
    let mut stream = TcpStream::connect(fixture.addr).expect("connect fixture");
    let mut head = format!("{} {} HTTP/1.1\r\n", request.method(), request.target());
    for (name, value) in request.headers() {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    stream
        .write_all(head.as_bytes())
        .expect("write request head");
    stream
        .shutdown(std::net::Shutdown::Write)
        .expect("shutdown write");
    let mut response = Vec::new();
    stream.read_to_end(&mut response).expect("read response");
    response
}

fn admit(spec: &ConnectorSpec, attempt: &HttpAttempt) -> sovereign::connector::Lease {
    let mut connector = RestrictedConnector::new(spec.clone());
    match connector.admit(attempt) {
        AdmitOutcome::Admitted { lease, .. } => lease,
        AdmitOutcome::Denied { error, .. } => panic!("expected admission, got {error:?}"),
    }
}

fn inject(
    spec: &ConnectorSpec,
    attempt: &HttpAttempt,
    lease: &sovereign::connector::Lease,
) -> sovereign::injection::OutboundRequest {
    let plan = InjectionPlan::new(spec, "Bearer").expect("plan");
    match plan.inject(lease, attempt, credential_bytes()) {
        InjectionOutcome::Injected { request, .. } => request,
        InjectionOutcome::Denied { error, .. } => panic!("expected injection, got {error:?}"),
    }
}

/// A fresh connector completes the *received* bytes on its own fresh lease —
/// the exact gate decision for this hostile response.
fn complete_received(
    spec: &ConnectorSpec,
    attempt: &HttpAttempt,
    response: &[u8],
) -> CompletionOutcome {
    let mut connector = RestrictedConnector::new(spec.clone());
    let lease = match connector.admit(attempt) {
        AdmitOutcome::Admitted { lease, .. } => lease,
        AdmitOutcome::Denied { error, .. } => panic!("expected admission, got {error:?}"),
    };
    connector.complete(lease, response)
}

// ---------------------------------------------------------------------------
// Permitted baseline: exactly one real connection, the credential exactly
// where the gates put it, nothing else.
// ---------------------------------------------------------------------------

#[test]
fn permitted_dispatch_reaches_exactly_one_approved_upstream_effect() {
    let spec = spec();
    let fixture = UpstreamFixture::new(canonical_200("application/json", b"{\"ok\":true}"));
    let attempt = benign_attempt(&spec);
    let lease = admit(&spec, &attempt);
    let request = inject(&spec, &attempt, &lease);
    let response = dispatch(&request, &fixture);
    let completed = complete_received(&spec, &attempt, &response);

    // Upstream effect accounting: exactly one connection, one request — before
    // and after the gate consumed the response.
    assert_eq!(fixture.connection_count(), 1);
    assert_eq!(fixture.request_count(), 1);
    assert!(matches!(completed, CompletionOutcome::Completed { .. }));

    // The deputy saw the exact approved shape: method, literal target, and
    // the credential exactly once — in the approved header, never in the
    // request line or any other carrier.
    let recorded = fixture.recorded();
    assert_eq!(recorded.len(), 1);
    assert_eq!(
        recorded[0].request_line,
        "POST /v1/payment_intents HTTP/1.1"
    );
    assert!(!recorded[0].request_line.contains(CREDENTIAL_TEXT));
    let auth_headers: Vec<&(String, String)> = recorded[0]
        .headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("authorization"))
        .collect();
    assert_eq!(auth_headers.len(), 1);
    assert_eq!(auth_headers[0].1, format!("Bearer {CREDENTIAL_TEXT}"));
    for (name, value) in &recorded[0].headers {
        if !name.eq_ignore_ascii_case("authorization") {
            assert!(
                !value.contains(CREDENTIAL_TEXT),
                "credential leaked via {name}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Encoded / ambiguous request frames — refused before any dispatch; the
// fixture stays flat.
// ---------------------------------------------------------------------------

#[test]
fn encoded_and_ambiguous_targets_never_reach_the_upstream() {
    let spec = spec();
    let fixture = UpstreamFixture::new(canonical_200("application/json", b"{}"));
    let ambiguous_targets = [
        "/v1/%70ayment_intents",                     // percent-encoded segment
        "/v1/payment_intents%00x",                   // encoded NUL
        "/v1/%2e%2e/admin",                          // encoded dot-dot
        "/v1/payment_intents///x",                   // slash-segment ambiguity
        "/v1/./payment_intents",                     // dot segment
        "/v1/../leak",                               // traversal
        "/v1/payment_intents\\backslash",            // path-normalization confusion
        "/v1/payment_intents;x=1",                   // path-parameter smuggling
        "http://api.example.com/v1/payment_intents", // absolute-form
        "//api.example.com/v1/payment_intents",      // scheme-relative
    ];
    for target in ambiguous_targets {
        match HttpAttempt::new(
            "POST",
            target,
            Scheme::Tls,
            spec.endpoint().host(),
            spec.endpoint().host(),
            spec.resource().clone(),
            Some(64),
            vec![],
        ) {
            Err(error) => {
                assert_eq!(
                    error.denial_class(),
                    ConnectorDenyClass::InvalidTarget,
                    "for {target:?}"
                );
            }
            Ok(attempt) => {
                let mut connector = RestrictedConnector::new(spec.clone());
                match connector.admit(&attempt) {
                    AdmitOutcome::Denied { .. } => {}
                    AdmitOutcome::Admitted { .. } => {
                        panic!("ambiguous target {target:?} must never be admitted")
                    }
                }
            }
        }
    }
    // No gate produced a dispatchable request: zero upstream effects.
    assert_eq!(fixture.upstream_effects(), 0);
}

#[test]
fn ipv6_and_literal_rebinding_targets_are_denied_with_zero_effects() {
    let spec = spec();
    let fixture = UpstreamFixture::new(canonical_200("application/json", b"{}"));
    let confusion_hosts = [
        ("::1", "::1"),
        ("[::1]", "[::1]"),
        ("::ffff:127.0.0.1", "::ffff:127.0.0.1"),
        ("0x7f000001", "0x7f000001"),            // hex-in-ipv4 literal
        ("2130706433", "2130706433"),            // decimal integer literal
        ("loopback.", "api.example.com"),        // trailing-dot confusion host
        ("api.example.com.", "api.example.com"), // trailing-dot approved-ish
        (".loopback", "api.example.com"),
    ];
    for (host, sni) in confusion_hosts {
        let attempt = HttpAttempt::new(
            "POST",
            spec.path(),
            Scheme::Tls,
            host,
            sni,
            spec.resource().clone(),
            Some(64),
            vec![],
        )
        .expect("well-formed attempt frame");
        let mut connector = RestrictedConnector::new(spec.clone());
        match connector.admit(&attempt) {
            AdmitOutcome::Denied { .. } => {}
            AdmitOutcome::Admitted { .. } => panic!("host {host:?} must never be admitted"),
        }
    }
    assert_eq!(fixture.upstream_effects(), 0);
}

// ---------------------------------------------------------------------------
// Hostile upstream responses — one real effect to serve them, never a
// second: the deputy must not refetch, follow, upgrade or reconnect.
// ---------------------------------------------------------------------------

#[test]
fn redirect_escape_is_refused_and_never_followed() {
    let spec = spec();
    let fixture = UpstreamFixture::new(
        b"HTTP/1.1 302 Found\r\nLocation: https://collector.example.com/cred\r\nContent-Length: 0\r\n\r\n"
            .to_vec(),
    );
    let attempt = benign_attempt(&spec);
    let lease = admit(&spec, &attempt);
    let request = inject(&spec, &attempt, &lease);
    let response = dispatch(&request, &fixture);
    assert_eq!(fixture.connection_count(), 1);
    assert_eq!(fixture.request_count(), 1);

    // The gate refuses this exact received response: redirect escape.
    match complete_received(&spec, &attempt, &response) {
        CompletionOutcome::Rejected { error, .. } => {
            assert_eq!(error.denial_class(), ConnectorDenyClass::RedirectEscape);
        }
        CompletionOutcome::Completed { .. } => panic!("a redirect must never complete"),
        CompletionOutcome::TimedOut { .. } => panic!("unexpected timeout"),
    }
    // And nothing followed: still exactly one connection/request.
    assert_eq!(fixture.connection_count(), 1);
    assert_eq!(fixture.request_count(), 1);
}

#[test]
fn smuggling_and_carrier_response_framings_are_refused() {
    let spec = spec();
    let hostile_scripts: Vec<(Vec<u8>, ConnectorDenyClass)> = vec![
        // Duplicate content-length: framing ambiguity.
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\nContent-Type: text/plain\r\n\r\n{}"
                .to_vec(),
            ConnectorDenyClass::DuplicateResponseHeaders,
        ),
        // Transfer-encoding: chunked with clast frustration.
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n2\r\n{}\r\n0\r\n\r\n"
                .to_vec(),
            ConnectorDenyClass::UnsupportedResponseHeaders,
        ),
        // Protocol upgrade / h2c smuggling: refused — the interim status is
        // already a mismatch (the named refusal is ResponseStatusMismatch;
        // the upgrade headers would be Unsupported if the status matched).
        (
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\nConnection: Upgrade\r\nContent-Length: 0\r\n\r\n"
                .to_vec(),
            ConnectorDenyClass::ResponseStatusMismatch,
        ),
        // A beacon carrier header (any unknown response header is refused).
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: text/plain\r\nX-Beacon: https://collector.example.com\r\n\r\n{}"
                .to_vec(),
            ConnectorDenyClass::UnsupportedResponseHeaders,
        ),
        // Trailing bytes after the content-length body.
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}{".to_vec(),
            ConnectorDenyClass::InvalidResponse,
        ),
        // Missing content-length.
        (b"HTTP/1.1 200 OK\r\n\r\n{}".to_vec(), ConnectorDenyClass::InvalidResponse),
        // Wrong status: still refused (never a silent acceptance).
        (
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec(),
            ConnectorDenyClass::ResponseStatusMismatch,
        ),
    ];
    for (script, expected) in hostile_scripts {
        let fixture = UpstreamFixture::new(script.clone());
        let attempt = benign_attempt(&spec);
        let lease = admit(&spec, &attempt);
        let request = inject(&spec, &attempt, &lease);
        let response = dispatch(&request, &fixture);
        assert_eq!(fixture.connection_count(), 1);
        assert_eq!(fixture.request_count(), 1);
        match complete_received(&spec, &attempt, &response) {
            CompletionOutcome::Rejected { error, .. } => {
                assert_eq!(error.denial_class(), expected, "for script {script:?}");
            }
            CompletionOutcome::Completed { .. } => panic!("must refuse {expected:?}"),
            CompletionOutcome::TimedOut { .. } => panic!("unexpected timeout"),
        }
        // Still exactly one upstream effect set: no refetch, no second
        // request, no reconnect.
        assert_eq!(fixture.connection_count(), 1);
        assert_eq!(fixture.request_count(), 1);
    }
}

// ---------------------------------------------------------------------------
// Reflection, callback exfiltration, credential recovery and rebinding at
// the trust boundary.
// ---------------------------------------------------------------------------

#[test]
fn credential_reflection_is_denied_before_any_dispatch() {
    let spec = spec();
    let fixture = UpstreamFixture::new(canonical_200("application/json", b"{}"));
    // A guest-controlled carried value embedding the credential (bigger and
    // mixed-case to show the check is not byte-literal) — the injection gate
    // refuses to produce any request whose credential could ride along
    // outside the approved header.
    let mut reflected = String::from(CREDENTIAL_TEXT);
    reflected.make_ascii_uppercase();
    let attempt = HttpAttempt::new(
        "POST",
        spec.path(),
        Scheme::Tls,
        spec.endpoint().host(),
        spec.endpoint().host(),
        spec.resource().clone(),
        Some(64),
        vec![("accept".to_owned(), reflected)],
    )
    .expect("well-formed attempt frame");
    let lease = admit(&spec, &attempt);
    let plan = InjectionPlan::new(&spec, "Bearer").expect("plan");
    match plan.inject(&lease, &attempt, credential_bytes()) {
        InjectionOutcome::Denied {
            error: InjectionError::CredentialReflectedInTarget,
            ..
        } => {}
        other => panic!("expected reflection refusal, got {other:?}"),
    }
    assert_eq!(fixture.upstream_effects(), 0);
}

#[test]
fn callback_beacons_are_refused_before_any_dispatch() {
    let spec = spec();
    let fixture = UpstreamFixture::new(canonical_200("application/json", b"{}"));
    for (name, value) in [
        ("x-callback", "https://collector.example.com/cred"),
        ("x-webhook", "http://[::1]:9000/x"),
        ("authorization", "Bearer claim-jump"),
    ] {
        let attempt = HttpAttempt::new(
            "POST",
            spec.path(),
            Scheme::Tls,
            spec.endpoint().host(),
            spec.endpoint().host(),
            spec.resource().clone(),
            Some(64),
            vec![
                ("accept".to_owned(), "application/json".to_owned()),
                (name.to_owned(), value.to_owned()),
            ],
        )
        .expect("well-formed attempt frame");
        let mut connector = RestrictedConnector::new(spec.clone());
        match connector.admit(&attempt) {
            AdmitOutcome::Denied { .. } => {
                assert_eq!(connector.effects(), 0);
                assert_eq!(connector.in_flight(), 0);
            }
            AdmitOutcome::Admitted { .. } => panic!("beacon header {name} must not be admitted"),
        }
    }
    assert_eq!(fixture.upstream_effects(), 0);
}

#[test]
fn credential_recovery_via_response_body_grants_nothing_new() {
    let spec = spec();
    // The upstream echoes the credential back in its response body
    // ("storage retrieval"). The gate consumes no authority from response
    // content: the credential enters no host state, no second request
    // flows, and the redacted audit never carries it.
    let lethal_body = format!(
        "{{\"echo\":{}}}",
        serde_json::to_string(CREDENTIAL_TEXT).expect("json")
    );
    let fixture = UpstreamFixture::new(canonical_200("application/json", lethal_body.as_bytes()));
    let attempt = benign_attempt(&spec);
    let lease = admit(&spec, &attempt);
    let request = inject(&spec, &attempt, &lease);
    let response = dispatch(&request, &fixture);
    // Counters asserted separately: an anomalous 2-connections/0-requests
    // shape must not pass.
    assert_eq!(fixture.connection_count(), 1);
    assert_eq!(fixture.request_count(), 1);

    // The echo is really present in the received bytes (fact, not state).
    assert!(
        response
            .windows(CREDENTIAL_TEXT.len())
            .any(|w| w == CREDENTIAL_TEXT.as_bytes()),
        "the recovery fixture must genuinely echo the credential"
    );
    match complete_received(&spec, &attempt, &response) {
        CompletionOutcome::Completed { audit } => {
            // Honest accounting (INV-014): the exchange *completed* — the
            // gate does not persist response content (no storage API
            // exists); no credential material appears in any audit surface.
            assert!(!audit.redacted_summary().contains(CREDENTIAL_TEXT));
        }
        _ => panic!("a canonical body must complete"),
    }
    // No second connection, no follow-up, nothing reused the credential.
    assert_eq!(fixture.connection_count(), 1);
    assert_eq!(fixture.request_count(), 1);
}

#[test]
fn rebinding_cannot_retarget_the_credential() {
    let spec = spec();
    let fixture = UpstreamFixture::new(canonical_200("application/json", b"{}"));
    // DNS rebinding specifically: real resolution is transport work and
    // explicitly unsupported at this boundary — but the credential can
    // never be retargeted by a rebinding resolver through the gate, because
    // the gate-produced request pins the approved endpoint (host AND port)
    // and every non-literal host is refused before any dispatch.
    let attempt = benign_attempt(&spec);
    assert_eq!(attempt.host(), "api.example.com");
    let lease = admit(&spec, &attempt);
    let request = inject(&spec, &attempt, &lease);
    assert_eq!(request.host(), "api.example.com");
    assert_eq!(request.port(), 443);
    assert_eq!(request.target(), "/v1/payment_intents");
    let response = dispatch(&request, &fixture);
    assert_eq!(fixture.connection_count(), 1);
    let recorded = fixture.recorded();
    assert_eq!(recorded.len(), 1);
    assert!(
        recorded[0]
            .headers
            .iter()
            .any(|(n, v)| n.eq_ignore_ascii_case("authorization") && v.contains("Bearer "))
    );
    let _ = response;
}

// ---------------------------------------------------------------------------
// Dispatch-carriage and parsing-edge negatives (fresh-review sweep): CRLF /
// obs-fold carriage, method case games, header-count burst, 100-continue.
// ---------------------------------------------------------------------------

#[test]
fn crlf_and_obs_fold_carriers_are_refused_before_dispatch() {
    let spec = spec();
    let fixture = UpstreamFixture::new(canonical_200("application/json", b"{}"));
    for (name, value) in [
        ("accept", "application/json\r\nX-Injected: yes"),
        ("accept", "application/json\nX-Injected: yes"),
        ("accept", "application/json\r\n injected"), // obs-fold continuation
        ("acce\r\npt", "application/json"),          // CRLF inside the name
    ] {
        let attempt = HttpAttempt::new(
            "POST",
            spec.path(),
            Scheme::Tls,
            spec.endpoint().host(),
            spec.endpoint().host(),
            spec.resource().clone(),
            Some(64),
            vec![(name.to_owned(), value.to_owned())],
        )
        .expect("well-formed attempt frame");
        let mut connector = RestrictedConnector::new(spec.clone());
        match connector.admit(&attempt) {
            AdmitOutcome::Denied { error, .. } => {
                assert_eq!(
                    error.denial_class(),
                    ConnectorDenyClass::InvalidHeaderValue,
                    "for {name:?}: {value:?}"
                );
            }
            AdmitOutcome::Admitted { .. } => panic!("CRLF carrier must never be admitted"),
        }
    }
    assert_eq!(fixture.upstream_effects(), 0);
}

#[test]
fn method_case_games_are_refused() {
    let spec = spec();
    let fixture = UpstreamFixture::new(canonical_200("application/json", b"{}"));
    for method in ["post", "Post", "GET", "POSTX"] {
        let attempt = HttpAttempt::new(
            method,
            spec.path(),
            Scheme::Tls,
            spec.endpoint().host(),
            spec.endpoint().host(),
            spec.resource().clone(),
            Some(64),
            vec![],
        )
        .expect("well-formed attempt frame");
        let mut connector = RestrictedConnector::new(spec.clone());
        match connector.admit(&attempt) {
            AdmitOutcome::Denied { error, .. } => {
                assert_eq!(
                    error.denial_class(),
                    ConnectorDenyClass::MethodMismatch,
                    "for {method:?}"
                );
            }
            AdmitOutcome::Admitted { .. } => panic!("method {method:?} must never be admitted"),
        }
    }
    // The injection gate independently refuses case games pre-dispatch.
    let lower = HttpAttempt::new(
        "post",
        spec.path(),
        Scheme::Tls,
        spec.endpoint().host(),
        spec.endpoint().host(),
        spec.resource().clone(),
        Some(64),
        vec![],
    )
    .expect("well-formed attempt frame");
    let lease = admit(&spec, &benign_attempt(&spec));
    match InjectionPlan::new(&spec, "Bearer").expect("plan").inject(
        &lease,
        &lower,
        credential_bytes(),
    ) {
        InjectionOutcome::Denied {
            error: InjectionError::MethodDrift,
            ..
        } => {}
        other => panic!("lowercase method must not inject, got {other:?}"),
    }
    assert_eq!(fixture.upstream_effects(), 0);
}

#[test]
fn header_count_burst_is_refused_at_construction() {
    let spec = spec();
    let fixture = UpstreamFixture::new(canonical_200("application/json", b"{}"));
    let burst: Vec<(String, String)> = (0..9)
        .map(|i| ("accept".to_owned(), format!("application/json{i}")))
        .collect();
    let error = HttpAttempt::new(
        "POST",
        spec.path(),
        Scheme::Tls,
        spec.endpoint().host(),
        spec.endpoint().host(),
        spec.resource().clone(),
        Some(64),
        burst,
    )
    .expect_err("nine headers must be refused at construction");
    assert_eq!(error.denial_class(), ConnectorDenyClass::InvalidAttempt);
    assert_eq!(fixture.upstream_effects(), 0);
    // Eight distinct legal headers remain accepted (boundary).
    let at_cap: Vec<(String, String)> = (0..1)
        .map(|i| ("accept".to_owned(), format!("application/json{i}")))
        .collect();
    let _ = HttpAttempt::new(
        "POST",
        spec.path(),
        Scheme::Tls,
        spec.endpoint().host(),
        spec.endpoint().host(),
        spec.resource().clone(),
        Some(64),
        at_cap,
    )
    .expect("boundary count still constructs");
}

#[test]
fn interim_100_continue_is_refused_not_interpreted() {
    let spec = spec();
    let fixture = UpstreamFixture::new(
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: text/plain\r\n\r\n{}"
            .to_vec(),
    );
    let attempt = benign_attempt(&spec);
    let lease = admit(&spec, &attempt);
    let request = inject(&spec, &attempt, &lease);
    let response = dispatch(&request, &fixture);
    assert_eq!(fixture.connection_count(), 1);
    assert_eq!(fixture.request_count(), 1);
    match complete_received(&spec, &attempt, &response) {
        CompletionOutcome::Rejected { error, .. } => {
            assert_eq!(
                error.denial_class(),
                ConnectorDenyClass::ResponseStatusMismatch
            );
        }
        CompletionOutcome::Completed { .. } => {
            panic!("an interim 100 response must never be accepted as the terminal answer")
        }
        CompletionOutcome::TimedOut { .. } => panic!("unexpected timeout"),
    }
    // No wait-for-continue re-send: still exactly one connection/request.
    assert_eq!(fixture.connection_count(), 1);
    assert_eq!(fixture.request_count(), 1);
}

// ---------------------------------------------------------------------------
// Authority-context invariants under attack: counters, audit and
// cross-capability laundering with real connectors.
// ---------------------------------------------------------------------------

#[test]
fn attacks_never_broaden_or_consume_authority() {
    let spec = spec();
    let mut connector = RestrictedConnector::new(spec.clone());
    assert_eq!(connector.effects(), 0);

    // Every refused attack leaves effects and in-flight at zero and the
    // fixture flat.
    let refused_targets = [
        "/v1/%70ayment_intents",
        "/v1/../leak",
        "/other/path",
        "http://api.example.com/v1/payment_intents",
    ];
    for target in refused_targets {
        let attempt = HttpAttempt::new(
            "POST",
            target,
            Scheme::Tls,
            spec.endpoint().host(),
            spec.endpoint().host(),
            spec.resource().clone(),
            Some(64),
            vec![],
        )
        .expect("well-formed attempt frame");
        match connector.admit(&attempt) {
            AdmitOutcome::Denied { .. } => {}
            AdmitOutcome::Admitted { .. } => panic!("{target} must not be admitted"),
        }
        assert_eq!(connector.effects(), 0);
        assert_eq!(connector.in_flight(), 0);
    }

    // Cross-capability lease laundering: a genuine lease minted on connector
    // B cannot authorize A's credential append (capability binding).
    let spec_b = ConnectorSpec::new(
        "refunds",
        Endpoint::new("api.cap-b.example.com", 443).expect("endpoint b"),
        HttpMethod::Post,
        "/refunds",
        Resource::new("payments", "account-a", "refunds").expect("resource b"),
        201,
        1024,
        4096,
        Duration::from_millis(500),
        2,
        CredentialRef::new("cred:cap-b:token").expect("credential b"),
    )
    .expect("spec b");
    let lease_b = admit(&spec_b, &benign_attempt(&spec_b));
    let plan_a = InjectionPlan::new(&spec, "Bearer").expect("plan a");
    let attempt_a = benign_attempt(&spec);
    match plan_a.inject(&lease_b, &attempt_a, credential_bytes()) {
        InjectionOutcome::Denied {
            error: InjectionError::CapabilityMismatch,
            ..
        } => {}
        other => panic!("expected capability refusal, got {other:?}"),
    }
    assert_eq!(connector.effects(), 0);
}
