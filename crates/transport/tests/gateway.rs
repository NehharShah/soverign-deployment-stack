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

fn http_message(generation: &str, destination: std::net::SocketAddr) -> serde_json::Value {
    let mut value = message(generation);
    value["destination"] = serde_json::json!(destination.to_string());
    value["method"] = serde_json::json!("POST");
    value["path"] = serde_json::json!("/records");
    value
}
fn http_policy(listener: &TcpListener) -> FixturePolicy {
    FixturePolicy::accept_local_http_fixture(
        capability("alpha", &limits()),
        listener.local_addr().unwrap(),
        &"a".repeat(64),
    )
    .unwrap()
}
fn read_http(stream: &mut TcpStream, address: std::net::SocketAddr) -> Vec<u8> {
    use std::io::Read;
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        stream.read_exact(&mut byte).unwrap();
        head.push(byte[0]);
        assert!(head.len() <= 1024);
    }
    let text = String::from_utf8(head).unwrap();
    let lines: Vec<_> = text.split("\r\n").collect();
    assert_eq!(lines[0], "POST /records HTTP/1.1");
    assert_eq!(lines[1], format!("Host: {address}"));
    assert_eq!(lines[3], "Content-Type: application/octet-stream");
    assert_eq!(lines[4], "Connection: close");
    assert_eq!(&lines[5..], ["", ""]);
    let length: usize = lines[2]
        .strip_prefix("Content-Length: ")
        .unwrap()
        .parse()
        .unwrap();
    assert!(length <= 64);
    let mut body = vec![0; length];
    stream.read_exact(&mut body).unwrap();
    body
}
fn http_reply(body: &[u8]) -> Vec<u8> {
    let mut bytes=format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n",body.len()).into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

#[test]
fn http_fixture_checks_destination_method_path_and_resource_before_dial() {
    use std::io::Write;
    let directory = Directory::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let mut endpoint =
        Endpoint::bind_gateway(&directory.socket(), binding(), Some(http_policy(&listener)))
            .unwrap();
    let valid = http_message(endpoint.generation(), address);
    let mut bad = Vec::new();
    for (key, value) in [
        ("destination", "169.254.169.254:80"),
        ("destination", "10.77.0.1:80"),
        ("destination", "[fd00:ec2::254]:80"),
        ("destination", "[fd00::1]:80"),
        ("destination", "[fe80::1%lo]:80"),
        ("destination", "localhost:80"),
        ("destination", "http://127.0.0.1:80"),
        ("destination", "127.0.0.1:1"),
        ("method", "GET"),
        ("method", "CONNECT"),
        ("method", "POST\r\nX: injected"),
        ("path", "/other"),
        ("path", "/records?target=other"),
        ("path", "/%72ecords"),
        ("path", "http://other/records"),
        ("operation", "fixture.delete"),
        ("capability", "other"),
        ("generation", "old"),
        ("headers", "Host: other"),
    ] {
        let mut request = valid.clone();
        request[key] = serde_json::json!(value);
        bad.push(request.to_string());
    }
    for key in ["namespace", "owner", "name"] {
        let mut request = valid.clone();
        request["resource"][key] = serde_json::json!("other");
        bad.push(request.to_string());
    }
    for key in ["destination", "method", "path"] {
        let mut request = valid.clone();
        request.as_object_mut().unwrap().remove(key);
        bad.push(request.to_string());
    }
    bad.push(valid.to_string().replacen('{', "{\"method\":\"POST\",", 1));
    for request in &bad {
        assert_eq!(call(&directory, request.clone()), b"DENIED");
    }
    assert_no_connection(&listener);
    let sink = thread::spawn(move || {
        for expected in ["hello".to_owned(), "λ".repeat(32)] {
            let mut stream = accept(&listener);
            let body = read_http(&mut stream, address);
            assert_eq!(body, expected.as_bytes());
            stream.write_all(&http_reply(&body)).unwrap();
        }
        listener
    });
    assert_ne!(call(&directory, valid.to_string()), b"DENIED");
    let mut unicode = valid;
    unicode["payload"] = serde_json::json!("λ".repeat(32));
    assert_ne!(call(&directory, unicode.to_string()), b"DENIED");
    assert_no_connection(&sink.join().unwrap());
    let stats = endpoint.close().unwrap();
    assert_eq!(stats.gateway.denied, bad.len() as u64);
    assert_eq!(stats.gateway.completed, 2);
    assert_eq!(stats.gateway.dispatched, 2);
}

#[test]
fn http_and_framed_policy_modes_have_distinct_snapshots_and_no_schema_fallback() {
    let directory = Directory::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    assert_ne!(policy(&listener).digest(), http_policy(&listener).digest());
    for http in [false, true] {
        let selected = if http {
            http_policy(&listener)
        } else {
            policy(&listener)
        };
        let mut endpoint =
            Endpoint::bind_gateway(&directory.socket(), binding(), Some(selected)).unwrap();
        let wrong = if http {
            message(endpoint.generation())
        } else {
            http_message(endpoint.generation(), listener.local_addr().unwrap())
        };
        assert_eq!(call(&directory, wrong.to_string()), b"DENIED");
        assert_no_connection(&listener);
        endpoint.close().unwrap();
    }
    for address in [
        "169.254.169.254:80",
        "10.77.0.1:80",
        "[fd00:ec2::254]:80",
        "[fd00::1]:80",
    ] {
        assert!(
            FixturePolicy::accept_local_http_fixture(
                capability("alpha", &limits()),
                address.parse().unwrap(),
                &"a".repeat(64)
            )
            .is_err()
        );
    }
}

#[test]
fn hostile_http_responses_never_redirect_retry_or_return_unbounded_data() {
    use std::io::Write;
    for mode in [
        "redirect",
        "duplicate",
        "chunked",
        "oversized",
        "unknown",
        "truncated",
        "mismatch",
        "timeout",
    ] {
        let directory = Directory::new();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let trap = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = trap.local_addr().unwrap();
        let mut endpoint =
            Endpoint::bind_gateway(&directory.socket(), binding(), Some(http_policy(&listener)))
                .unwrap();
        let sink = thread::spawn(move || {
            let mut stream = accept(&listener);
            let body = read_http(&mut stream, address);
            assert_eq!(body, b"hello");
            let response=match mode {
                "redirect"=>format!("HTTP/1.1 302 Found\r\nLocation: http://{target}/other\r\nContent-Length: 0\r\n\r\n").into_bytes(),
                "duplicate"=>b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello".to_vec(),
                "chunked"=>b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n".to_vec(),
                "oversized"=>b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n".to_vec(),
                "unknown"=>b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nUpgrade: socket\r\n\r\nhello".to_vec(),
                "truncated"=>b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nx".to_vec(),
                "mismatch"=>http_reply(b"other"),
                "timeout"=>{thread::sleep(Duration::from_millis(1300)); vec![]},
                _=>unreachable!(),
            };
            let _ = stream.write_all(&response);
            listener
        });
        let start = Instant::now();
        assert_eq!(
            call(
                &directory,
                http_message(endpoint.generation(), address).to_string()
            ),
            b"FAILED"
        );
        assert!(start.elapsed() < Duration::from_secs(3));
        assert_no_connection(&sink.join().unwrap());
        assert_no_connection(&trap);
        let stats = endpoint.close().unwrap();
        assert_eq!(stats.gateway.dispatched, 1);
        assert_eq!(stats.gateway.failed, 1);
        assert_eq!(stats.gateway.denied, 0);
    }
}

#[test]
fn explicitly_accepted_ipv6_loopback_operation_uses_exact_host_header() {
    use std::io::Write;
    let directory = Directory::new();
    let listener = TcpListener::bind("[::1]:0").unwrap();
    let address = listener.local_addr().unwrap();
    let mut endpoint =
        Endpoint::bind_gateway(&directory.socket(), binding(), Some(http_policy(&listener)))
            .unwrap();
    let sink = thread::spawn(move || {
        let mut stream = accept(&listener);
        let body = read_http(&mut stream, address);
        stream.write_all(&http_reply(&body)).unwrap();
    });
    assert_ne!(
        call(
            &directory,
            http_message(endpoint.generation(), address).to_string()
        ),
        b"DENIED"
    );
    sink.join().unwrap();
    assert_eq!(endpoint.close().unwrap().gateway.completed, 1);
}
