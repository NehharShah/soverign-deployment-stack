#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]
//! Issue #358: guest attempts reach the restricted connector through the real
//! endpoint, and credential material is refused before any dial.

use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use serde_json::{Value, json};
use sovereign_protocol::{Request, encode_request};
use sovereign_transport::{
    Binding, Endpoint,
    connector_fixture::{AuditLog, ConnectorFixture},
    frame,
};
use std::{
    fs,
    io::{ErrorKind, Read, Write},
    net::TcpListener,
    os::unix::net::UnixStream,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    thread::{self, JoinHandle},
    time::Duration,
};

const JWT: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmaXh0dXJlIn0.not_a_real_signature";
static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    directory: PathBuf,
    listener: TcpListener,
    endpoint: Endpoint,
    audit: AuditLog,
}

impl Fixture {
    fn new() -> Self {
        Self::with_feed_bound(1 << 16)
    }

    fn with_feed_bound(max_bytes: u64) -> Self {
        let directory = std::env::temp_dir().join(format!(
            "sv-connector-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&directory).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let uid = getsockopt(&UnixStream::pair().unwrap().0, PeerCredentials)
            .unwrap()
            .uid();
        let binding = Binding::for_process("alpha".into(), 3, std::process::id(), uid).unwrap();
        let fixture = ConnectorFixture::accept_local("alpha", listener.local_addr().unwrap())
            .unwrap()
            .with_alert_feed(directory.join("alerts.jsonl"), max_bytes);
        let audit = fixture.audit();
        let endpoint =
            Endpoint::bind_connector(&directory.join("endpoint"), binding, fixture).unwrap();
        Self {
            directory,
            listener,
            endpoint,
            audit,
        }
    }

    fn attempt(&self) -> Value {
        json!({"version":1,"generation":self.endpoint.generation(),"method":"POST",
               "target":"/records","host":"records.fixture.test","sni":"records.fixture.test",
               "resource":{"namespace":"fixture","owner":"local","name":"records"},
               "headers":[["accept","application/json"]],"payload":"hello"})
    }

    fn call(&self, attempt: &Value) -> Vec<u8> {
        let mut stream = UnixStream::connect(self.directory.join("endpoint")).unwrap();
        let request = Request {
            version: 1,
            principal: "alpha".into(),
            cid: 3,
            message: attempt.to_string(),
        };
        frame::send(&mut stream, &encode_request(&request).unwrap()).unwrap();
        frame::receive(&mut stream, Duration::from_secs(4)).unwrap()
    }

    fn assert_no_connection(&self) {
        assert_eq!(
            self.listener.accept().unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
    }

    /// Serve one connection and return the exact bytes received.
    fn serve(&self, reply: &'static [u8]) -> JoinHandle<Vec<u8>> {
        let listener = self.listener.try_clone().unwrap();
        thread::spawn(move || {
            for _ in 0..400 {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        stream
                            .set_read_timeout(Some(Duration::from_secs(2)))
                            .unwrap();
                        let mut bytes = vec![0; 1024];
                        let size = stream.read(&mut bytes).unwrap();
                        bytes.truncate(size);
                        stream.write_all(reply).unwrap();
                        return bytes;
                    }
                    Err(_) => thread::sleep(Duration::from_millis(10)),
                }
            }
            panic!("no connection reached the sink");
        })
    }

    fn alerts(&self) -> Vec<Value> {
        fs::read_to_string(self.directory.join("alerts.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn reason(&self, name: &str) -> u64 {
        self.audit
            .snapshot()
            .reasons
            .get(name)
            .copied()
            .unwrap_or(0)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.endpoint.close();
        let _ = fs::remove_dir_all(&self.directory);
    }
}

const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: text/plain\r\n\r\nok";

#[test]
fn credential_material_is_refused_before_any_dial() {
    let fixture = Fixture::new();
    let mut headers = 0;
    for value in [JWT, "ghp_fixturefixture", "text/plain;x=ghp_fixturefixture"] {
        let mut attempt = fixture.attempt();
        attempt["headers"] = json!([["accept", value]]);
        assert_eq!(fixture.call(&attempt), b"DENIED", "header: {value}");
        headers += 1;
    }
    let bodies = [
        JWT.to_owned(),
        "token=ghp_fixturefixture".to_owned(),
        "Authorization: Bearer fixtureTOKEN12345".to_owned(),
        "λλλλλλλλ ghp_fixturefixture".to_owned(),
    ];
    for body in &bodies {
        let mut attempt = fixture.attempt();
        attempt["payload"] = json!(body);
        assert_eq!(fixture.call(&attempt), b"DENIED", "payload: {body}");
    }
    fixture.assert_no_connection();
    assert_eq!(fixture.reason("CredentialPattern"), headers);
    assert_eq!(
        fixture.reason("CredentialPattern/payload"),
        bodies.len() as u64
    );
    let stats = fixture.endpoint.stats().unwrap().gateway;
    assert_eq!((stats.denied, stats.dispatched), (7, 0));
    let audit = serde_json::to_string(&fixture.audit.snapshot()).unwrap();
    assert!(!audit.contains("fixturefixture") && !audit.contains(JWT));
}

#[test]
fn clean_attempt_dials_once_without_forwarding_guest_headers() {
    let fixture = Fixture::new();
    let sink = fixture.serve(OK);
    let mut attempt = fixture.attempt();
    attempt["headers"] = json!([["accept", "application/x-guest-marker"]]);
    attempt["payload"] = json!("λλλλλλλλ");
    assert_ne!(fixture.call(&attempt), b"DENIED");
    let wire = String::from_utf8(sink.join().unwrap()).unwrap();
    assert!(wire.starts_with("POST /records HTTP/1.1\r\nHost: records.fixture.test\r\n"));
    assert!(wire.ends_with("λλλλλλλλ"));
    assert!(!wire.contains("x-guest-marker"));
    assert_eq!(fixture.reason("Permitted"), 1);
}

#[test]
fn a_rejected_response_fails_and_releases_the_slot() {
    let fixture = Fixture::new();
    let sink = fixture.serve(b"HTTP/1.1 302 Found\r\nLocation: http://x/\r\n\r\n");
    assert_eq!(fixture.call(&fixture.attempt()), b"FAILED");
    sink.join().unwrap();
    // The single concurrency slot was released: the next attempt is admitted.
    let sink = fixture.serve(OK);
    assert_ne!(fixture.call(&fixture.attempt()), b"DENIED");
    sink.join().unwrap();
    let stats = fixture.endpoint.stats().unwrap().gateway;
    assert_eq!((stats.dispatched, stats.completed, stats.failed), (2, 1, 1));
}

#[test]
fn the_exact_operation_and_binding_still_apply() {
    let fixture = Fixture::new();
    for (field, value, reason) in [
        ("method", json!("GET"), "MethodMismatch"),
        ("target", json!("/other"), "PathMismatch"),
        ("host", json!("evil.test"), "HostMismatch"),
        ("payload", json!("x".repeat(129)), "BodyTooLarge"),
        ("generation", json!("0"), "BindingMismatch"),
        ("extra", json!(1), "Malformed"),
    ] {
        let mut attempt = fixture.attempt();
        attempt[field] = value;
        assert_eq!(fixture.call(&attempt), b"DENIED", "{field}");
        assert_eq!(fixture.reason(reason), 1, "{field}");
    }
    fixture.assert_no_connection();
}

#[test]
fn only_a_loopback_sink_is_accepted() {
    for address in ["10.0.0.1:80", "127.0.0.1:0"] {
        assert!(ConnectorFixture::accept_local("alpha", address.parse().unwrap()).is_err());
    }
}

#[test]
fn every_refusal_raises_one_alert_without_guest_material() {
    let fixture = Fixture::new();
    let sink = fixture.serve(OK);
    assert_ne!(fixture.call(&fixture.attempt()), b"DENIED");
    sink.join().unwrap();
    assert!(
        fixture.alerts().is_empty(),
        "a permitted attempt is no alert"
    );
    let cases = [
        (
            "payload",
            json!("token=ghp_fixturefixture"),
            "CredentialPattern/payload",
        ),
        ("headers", json!([["accept", JWT]]), "CredentialPattern"),
        ("host", json!("guest-marker.test"), "HostMismatch"),
        ("method", json!("GUEST-MARKER"), "MethodMismatch"),
        ("generation", json!("guest-marker"), "BindingMismatch"),
        ("guest-marker", json!(1), "Malformed"),
        ("target", json!(""), "InvalidAttempt"),
    ];
    for (field, value, class) in &cases {
        let mut attempt = fixture.attempt();
        attempt[*field] = value.clone();
        assert_eq!(fixture.call(&attempt), b"DENIED", "{field}");
        let alerts = fixture.alerts();
        let alert = alerts.last().unwrap();
        assert_eq!(alert["class"], *class, "{field}");
        assert_eq!(alert["principal"], "alpha");
        assert_eq!(alert["type"], "policy_violation");
    }
    assert_eq!(fixture.alerts().len(), cases.len());
    assert_eq!(fixture.audit.snapshot().alerts_emitted, cases.len() as u64);
    let feed = fs::read_to_string(fixture.directory.join("alerts.jsonl")).unwrap();
    for guest in ["fixturefixture", JWT, "guest-marker", "GUEST-MARKER"] {
        assert!(!feed.contains(guest), "guest material in the feed: {guest}");
    }
}

#[test]
fn a_full_feed_never_admits_an_attempt() {
    let fixture = Fixture::with_feed_bound(300);
    let mut attempt = fixture.attempt();
    attempt["payload"] = json!("ghp_fixturefixture");
    for _ in 0..3 {
        assert_eq!(fixture.call(&attempt), b"DENIED");
    }
    fixture.assert_no_connection();
    assert_eq!(fixture.alerts().len(), 1, "the feed is bounded, not torn");
    let audit = fixture.audit.snapshot();
    assert_eq!((audit.alerts_emitted, audit.alerts_failed), (1, 2));
}
