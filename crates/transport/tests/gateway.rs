#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use sovereign::authority::{Capability, Constraint, Operation, Resource, Workload};
use sovereign_protocol::{Request, encode_request};
use sovereign_transport::{Binding, Endpoint, frame, gateway::FixturePolicy};
use std::{
    fs, io,
    net::{TcpListener, TcpStream},
    os::unix::net::UnixStream,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "sv-gateway-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn socket(&self) -> PathBuf {
        self.0.join("endpoint")
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn binding() -> Binding {
    Binding::for_process(
        "alpha".into(),
        3,
        std::process::id(),
        getsockopt(&UnixStream::pair().unwrap().0, PeerCredentials)
            .unwrap()
            .uid(),
    )
    .unwrap()
}
fn capability(workload: &str, limits: &[Constraint]) -> Capability {
    Capability::new(
        "record",
        Workload::new(workload).unwrap(),
        Operation::new("fixture.record").unwrap(),
        Resource::new("fixture", "local", "records").unwrap(),
        limits.iter().copied(),
    )
    .unwrap()
}
fn limits() -> [Constraint; 2] {
    [
        Constraint::max_request_bytes(64).unwrap(),
        Constraint::max_response_bytes(64).unwrap(),
    ]
}
fn policy(listener: &TcpListener) -> FixturePolicy {
    FixturePolicy::accept_local_fixture(
        capability("alpha", &limits()),
        listener.local_addr().unwrap(),
        &"a".repeat(64),
    )
    .unwrap()
}
fn message(generation: &str) -> serde_json::Value {
    serde_json::json!({"version":1,"generation":generation,"capability":"record","operation":"fixture.record",
                      "resource":{"namespace":"fixture","owner":"local","name":"records"},"payload":"hello"})
}
fn call(endpoint: &Directory, message: String) -> Vec<u8> {
    let mut stream = UnixStream::connect(endpoint.socket()).unwrap();
    let request = encode_request(&Request {
        version: 1,
        principal: "alpha".into(),
        cid: 3,
        message,
    })
    .unwrap();
    frame::send(&mut stream, &request).unwrap();
    frame::receive(&mut stream, Duration::from_secs(4)).unwrap()
}
fn accept(listener: &TcpListener) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let start = Instant::now();
    loop {
        match listener.accept() {
            Ok((stream, _)) => return stream,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                assert!(start.elapsed() < Duration::from_secs(4));
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("{e}"),
        }
    }
}
fn assert_no_connection(listener: &TcpListener) {
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn absent_authority_and_wrong_workload_never_connect() {
    let directory = Directory::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut endpoint = Endpoint::bind_gateway(&directory.socket(), binding(), None).unwrap();
    assert_eq!(
        call(&directory, message(endpoint.generation()).to_string()),
        b"DENIED"
    );
    assert_eq!(call(&directory, "hello".into()), b"DENIED"); // no echo fallback
    assert_no_connection(&listener);
    assert_eq!(endpoint.close().unwrap().gateway.denied, 2);
    let wrong = FixturePolicy::accept_local_fixture(
        capability("beta", &limits()),
        listener.local_addr().unwrap(),
        &"a".repeat(64),
    )
    .unwrap();
    assert!(Endpoint::bind_gateway(&directory.socket(), binding(), Some(wrong)).is_err());
    assert!(!directory.socket().exists());
}

#[test]
fn exact_authority_and_strict_parser_reject_before_any_upstream_connection() {
    let directory = Directory::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut endpoint =
        Endpoint::bind_gateway(&directory.socket(), binding(), Some(policy(&listener))).unwrap();
    let valid = message(endpoint.generation());
    let mut bad = Vec::new();
    for (field, value) in [
        ("version", serde_json::json!(2)),
        ("generation", serde_json::json!("old")),
        ("capability", serde_json::json!("unknown")),
        ("operation", serde_json::json!("fixture.delete")),
        ("payload", serde_json::json!("x".repeat(65))),
        ("payload", serde_json::json!("λ".repeat(33))),
        ("payload", serde_json::json!("")),
        ("principal", serde_json::json!("beta")),
        ("evidence", serde_json::json!("VERIFIED")),
        ("destination", serde_json::json!("127.0.0.1:1")),
    ] {
        let mut request = valid.clone();
        request[field] = value;
        bad.push(request.to_string());
    }
    for field in ["namespace", "owner", "name"] {
        let mut request = valid.clone();
        request["resource"][field] = serde_json::json!("other");
        bad.push(request.to_string());
    }
    for field in [
        "version",
        "generation",
        "capability",
        "operation",
        "resource",
        "payload",
    ] {
        let mut request = valid.clone();
        request.as_object_mut().unwrap().remove(field);
        bad.push(request.to_string());
    }
    bad.extend([
        "not json".into(),
        "{} {}".into(),
        valid.to_string().replacen('{', "{\"version\":1,", 1),
    ]);
    for request in &bad {
        assert_eq!(call(&directory, request.clone()), b"DENIED");
    }
    assert_no_connection(&listener);
    let sink = thread::spawn(move || {
        let mut stream = accept(&listener);
        let bytes = frame::receive(&mut stream, frame::TIMEOUT).unwrap();
        assert_eq!(bytes, b"hello");
        frame::send(&mut stream, &bytes).unwrap();
    });
    assert_ne!(call(&directory, valid.to_string()), b"DENIED");
    sink.join().unwrap();
    let stats = endpoint.close().unwrap();
    assert_eq!(stats.accepted, 1);
    assert_eq!(stats.gateway.denied, bad.len() as u64);
    assert_eq!(stats.gateway.dispatched, 1);
    assert_eq!(stats.gateway.completed, 1);
    assert_eq!(stats.gateway.failed, 0);
}

#[test]
fn acceptance_rejects_unsupported_constraints_and_snapshot_digest_binds_config() {
    let address = "127.0.0.1:1234".parse().unwrap();
    let artifact = "a".repeat(64);
    for constraints in [
        vec![],
        vec![limits()[0]],
        vec![limits()[1]],
        vec![Constraint::max_request_bytes(65).unwrap(), limits()[1]],
    ] {
        assert!(
            FixturePolicy::accept_local_fixture(
                capability("alpha", &constraints),
                address,
                &artifact
            )
            .is_err()
        );
    }
    assert!(
        FixturePolicy::accept_local_fixture(
            capability("alpha", &limits()),
            "192.0.2.1:1234".parse().unwrap(),
            &artifact
        )
        .is_err()
    );
    assert!(
        FixturePolicy::accept_local_fixture(capability("alpha", &limits()), address, "VERIFIED")
            .is_err()
    );
    let baseline =
        FixturePolicy::accept_local_fixture(capability("alpha", &limits()), address, &artifact)
            .unwrap();
    let reordered = FixturePolicy::accept_local_fixture(
        capability("alpha", &[limits()[1], limits()[0]]),
        address,
        &artifact,
    )
    .unwrap();
    assert_eq!(baseline.digest(), reordered.digest());
    for (workload, destination, artifact) in [
        ("beta", address, artifact.clone()),
        ("alpha", "127.0.0.1:1235".parse().unwrap(), artifact.clone()),
        ("alpha", address, "b".repeat(64)),
    ] {
        let changed = FixturePolicy::accept_local_fixture(
            capability(workload, &limits()),
            destination,
            &artifact,
        )
        .unwrap();
        assert_ne!(baseline.digest(), changed.digest());
    }
}

#[test]
fn response_limit_is_checked_before_dispatch_and_upstream_failure_is_not_retried() {
    let directory = Directory::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let limited = FixturePolicy::accept_local_fixture(
        capability(
            "alpha",
            &[limits()[0], Constraint::max_response_bytes(4).unwrap()],
        ),
        listener.local_addr().unwrap(),
        &"a".repeat(64),
    )
    .unwrap();
    let mut endpoint =
        Endpoint::bind_gateway(&directory.socket(), binding(), Some(limited)).unwrap();
    assert_eq!(
        call(&directory, message(endpoint.generation()).to_string()),
        b"DENIED"
    );
    assert_no_connection(&listener);
    endpoint.close().unwrap();
    let mut endpoint =
        Endpoint::bind_gateway(&directory.socket(), binding(), Some(policy(&listener))).unwrap();
    let sink = thread::spawn(move || {
        let mut stream = accept(&listener);
        assert_eq!(
            frame::receive(&mut stream, frame::TIMEOUT).unwrap(),
            b"hello"
        );
        frame::send(&mut stream, b"unexpected upstream content").unwrap();
        listener
    });
    assert_eq!(
        call(&directory, message(endpoint.generation()).to_string()),
        b"FAILED"
    );
    assert_no_connection(&sink.join().unwrap());
    let stats = endpoint.close().unwrap();
    assert_eq!(stats.gateway.dispatched, 1);
    assert_eq!(stats.gateway.failed, 1);
    assert_eq!(stats.gateway.denied, 0);
    assert_eq!(stats.gateway.completed, 0);
}

#[test]
fn revocation_waits_for_bounded_admitted_work_and_new_generation_rejects_replay() {
    let directory = Directory::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut endpoint =
        Endpoint::bind_gateway(&directory.socket(), binding(), Some(policy(&listener))).unwrap();
    let old = message(endpoint.generation()).to_string();
    let (sent, received) = mpsc::channel();
    let sink = thread::spawn(move || {
        let mut stream = accept(&listener);
        frame::receive(&mut stream, frame::TIMEOUT).unwrap();
        sent.send(()).unwrap();
        // An unresponsive service cannot keep revocation waiting indefinitely.
        thread::sleep(Duration::from_millis(1300));
        listener
    });
    let path = directory.socket();
    let request = encode_request(&Request {
        version: 1,
        principal: "alpha".into(),
        cid: 3,
        message: old.clone(),
    })
    .unwrap();
    let caller = thread::spawn(move || {
        let mut client = UnixStream::connect(path).unwrap();
        frame::send(&mut client, &request).unwrap();
        let _ = frame::receive(&mut client, Duration::from_secs(3));
    });
    received.recv_timeout(Duration::from_secs(3)).unwrap();
    let start = Instant::now();
    let stats = endpoint.close().unwrap();
    assert!(start.elapsed() < Duration::from_secs(3));
    assert!(stats.revoked);
    assert_eq!(stats.gateway.failed, 1);
    assert_eq!(stats.gateway.dispatched, 1);
    caller.join().unwrap();
    let listener = sink.join().unwrap();
    let mut replacement =
        Endpoint::bind_gateway(&directory.socket(), binding(), Some(policy(&listener))).unwrap();
    assert_eq!(call(&directory, old), b"DENIED");
    assert_no_connection(&listener);
    replacement.close().unwrap();
}
