#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use sovereign_protocol::{
    frame,
    ingress::{AppReply, AppRequest},
};
use sovereign_transport::{Binding, ingress::Ingress};
use std::{
    fs,
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpStream},
    os::unix::net::{UnixListener, UnixStream},
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant},
};
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "sv-ingress-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn socket(&self) -> PathBuf {
        self.0.join("v.sock")
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn binding(pid: u32) -> Binding {
    let (s, _) = UnixStream::pair().unwrap();
    Binding::for_process(
        "alpha".into(),
        3,
        pid,
        getsockopt(&s, PeerCredentials).unwrap().uid(),
    )
    .unwrap()
}
fn accept(listener: &UnixListener) -> UnixStream {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match listener.accept() {
            Ok((s, _)) => return s,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline);
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("{e}"),
        }
    }
}
fn no_connection(listener: &UnixListener) {
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}
fn http(body: &[u8]) -> Vec<u8> {
    let mut bytes = format!(
        "POST /echo HTTP/1.1\r\nHost: alpha.test\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    bytes.extend_from_slice(body);
    bytes
}
fn exchange(address: SocketAddr, bytes: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    stream.write_all(bytes).unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
    let mut response = Vec::new();
    match stream.read_to_end(&mut response) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::ConnectionReset && !response.is_empty() => {}
        Err(e) => panic!("{e}"),
    }
    response
}
fn app(stream: &mut UnixStream) -> AppRequest {
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut command = Vec::new();
    while !command.ends_with(b"\n") {
        let mut b = [0];
        stream.read_exact(&mut b).unwrap();
        command.push(b[0]);
        assert!(command.len() <= 32);
    }
    assert_eq!(command, b"CONNECT 8000\n");
    stream.write_all(b"OK 1234\n").unwrap();
    AppRequest::decode(&frame::receive(stream, frame::TIMEOUT).unwrap()).unwrap()
}

#[test]
fn fixed_application_channel_returns_only_bounded_body() {
    let directory = Directory::new();
    let listener = UnixListener::bind(directory.socket()).unwrap();
    let mut ingress = Ingress::bind(
        &directory.socket(),
        binding(std::process::id()),
        "alpha.test",
    )
    .unwrap();
    let worker = thread::spawn(move || {
        for _ in 0..3 {
            let mut s = accept(&listener);
            let request = app(&mut s);
            frame::send(
                &mut s,
                &AppReply {
                    version: 1,
                    body: request.body,
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        }
        listener
    });
    for body in [
        b"hello".to_vec(),
        "λ".repeat(64).into_bytes(),
        b"CONNECT 7000\nPUT /actions HTTP/1.1\r\n\r\n".to_vec(),
    ] {
        let response = exchange(ingress.address(), &http(&body));
        assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
        assert!(response.ends_with(&body));
        assert!(response.windows(19).any(|x| x == b"Connection: close\r\n"));
    }
    let listener = worker.join().unwrap();
    no_connection(&listener);
    let stats = ingress.close().unwrap();
    assert_eq!(stats.accepted, 3);
    assert_eq!(stats.forwarded, 3);
    assert_eq!(stats.failed, 0);
}

#[test]
fn host_path_framing_and_tunnel_confusion_never_connects_to_vmm() {
    let directory = Directory::new();
    let listener = UnixListener::bind(directory.socket()).unwrap();
    let mut ingress = Ingress::bind(
        &directory.socket(),
        binding(std::process::id()),
        "alpha.test",
    )
    .unwrap();
    let base = String::from_utf8(http(b"x")).unwrap();
    let mut attacks = vec![];
    for target in [
        "http://alpha.test/echo",
        "//echo",
        "/%65cho",
        "/echo?port=7000",
        "/echo/../actions",
        "/echo%00",
        "/actions",
    ] {
        attacks.push(base.replacen("/echo", target, 1));
    }
    for host in [
        "beta.test",
        "alpha.test:7000",
        "alpha.test@127.0.0.1",
        "ALPHA.TEST",
    ] {
        attacks.push(base.replace("alpha.test", host));
    }
    for header in [
        "Host: alpha.test",
        "Content-Length: 1",
        "Transfer-Encoding: chunked",
        "Upgrade: websocket",
        "Connection: upgrade",
        "X-Forwarded-Host: beta.test",
        "X-Socket: /api.sock",
        "Authorization: Bearer test",
    ] {
        attacks.push(base.replace("\r\n\r\n", &format!("\r\n{header}\r\n\r\n")));
    }
    attacks.extend([
        base.replace("POST /echo", "CONNECT 127.0.0.1:7000"),
        base.replace("POST ", "GET "),
        base.replace("Content-Length: 1", "Content-Length: 01"),
        base.replace("Content-Length: 1", "Content-Length: +1"),
        base.replace("Content-Length: 1", "Content-Length: 129"),
        base.replace("Content-Length: 1\r\n", ""),
        base.replace("Host: alpha.test\r\n", ""),
        base.replace("HTTP/1.1", "HTTP/1.0"),
        base.replace("Host: alpha.test", &format!("Host: {}", "x".repeat(2048))),
        base.replace("Host: alpha.test", "Host: alpha.test\r\n more"),
    ]);
    for bytes in &attacks {
        assert!(
            exchange(ingress.address(), bytes.as_bytes()).starts_with(b"HTTP/1.1 400 Bad Request")
        );
    }
    no_connection(&listener);
    let stats = ingress.close().unwrap();
    assert_eq!(stats.rejected, attacks.len() as u64);
    assert_eq!(stats.forwarded, 0);
}

#[test]
fn partial_and_trickled_requests_share_a_deadline_and_revoke_cleanly() {
    let directory = Directory::new();
    let listener = UnixListener::bind(directory.socket()).unwrap();
    let mut ingress = Ingress::bind(
        &directory.socket(),
        binding(std::process::id()),
        "alpha.test",
    )
    .unwrap();
    assert!(exchange(ingress.address(), b"POST /echo HTTP/1.1\r\n").starts_with(b"HTTP/1.1 400"));
    let mut client = TcpStream::connect(ingress.address()).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut writer = client.try_clone().unwrap();
    let start = Instant::now();
    let sender = thread::spawn(move || {
        for byte in b"POST /echo HTTP/1.1\r\nHost: alpha.test\r\n" {
            if writer.write_all(&[*byte]).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(80));
        }
    });
    let mut response = Vec::new();
    let _ = client.read_to_end(&mut response);
    assert!(response.starts_with(b"HTTP/1.1 400"));
    assert!(start.elapsed() < Duration::from_secs(2));
    drop(client);
    sender.join().unwrap();
    let mut partial = TcpStream::connect(ingress.address()).unwrap();
    partial.write_all(b"POST").unwrap();
    let old_generation = ingress.generation().to_owned();
    ingress.close().unwrap();
    assert!(TcpStream::connect(ingress.address()).is_err());
    no_connection(&listener);
    let mut replacement = Ingress::bind(
        &directory.socket(),
        binding(std::process::id()),
        "alpha.test",
    )
    .unwrap();
    assert_ne!(replacement.generation(), old_generation);
    replacement.close().unwrap();
}

#[test]
fn replaced_socket_or_wrong_peer_cannot_receive_application_data() {
    let directory = Directory::new();
    let original = UnixListener::bind(directory.socket()).unwrap();
    let mut ingress = Ingress::bind(
        &directory.socket(),
        binding(std::process::id()),
        "alpha.test",
    )
    .unwrap();
    fs::rename(directory.socket(), directory.0.join("old.sock")).unwrap();
    let replacement = UnixListener::bind(directory.socket()).unwrap();
    assert!(exchange(ingress.address(), &http(b"x")).starts_with(b"HTTP/1.1 502"));
    no_connection(&original);
    no_connection(&replacement);
    ingress.close().unwrap();
    let mut wrong = Ingress::bind(&directory.socket(), binding(1), "alpha.test").unwrap();
    assert!(exchange(wrong.address(), &http(b"x")).starts_with(b"HTTP/1.1 502"));
    let mut connected = accept(&replacement);
    connected
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let mut byte = [0];
    assert_eq!(connected.read(&mut byte).unwrap(), 0); // no handshake or app data to wrong peer
    assert_eq!(wrong.close().unwrap().forwarded, 0);
}

#[test]
fn malformed_or_slow_guest_replies_fail_without_http_passthrough_or_retry() {
    for mode in [
        "version",
        "duplicate",
        "headers",
        "body",
        "length",
        "timeout",
    ] {
        let directory = Directory::new();
        let listener = UnixListener::bind(directory.socket()).unwrap();
        let mut ingress = Ingress::bind(
            &directory.socket(),
            binding(std::process::id()),
            "alpha.test",
        )
        .unwrap();
        let worker = thread::spawn(move || {
            let mut s = accept(&listener);
            app(&mut s);
            match mode {
                "version" => frame::send(&mut s, br#"{"version":2,"body":"bad"}"#).unwrap(),
                "duplicate" => {
                    frame::send(&mut s, br#"{"version":1,"version":1,"body":"bad"}"#).unwrap()
                }
                "headers" => frame::send(
                    &mut s,
                    br#"{"version":1,"body":"bad","headers":{"Connection":"upgrade"}}"#,
                )
                .unwrap(),
                "body" => frame::send(
                    &mut s,
                    &serde_json::to_vec(&serde_json::json!({"version":1,"body":"x".repeat(129)}))
                        .unwrap(),
                )
                .unwrap(),
                "length" => s.write_all(&1025_u32.to_be_bytes()).unwrap(),
                "timeout" => thread::sleep(Duration::from_millis(1300)),
                _ => unreachable!(),
            };
            listener
        });
        let started = Instant::now();
        let response = exchange(ingress.address(), &http(b"x"));
        assert!(response.starts_with(b"HTTP/1.1 502 Bad Gateway"));
        assert!(response.ends_with(b"FAILED"));
        assert!(started.elapsed() < Duration::from_secs(3));
        no_connection(&worker.join().unwrap());
        let stats = ingress.close().unwrap();
        assert_eq!(stats.failed, 1);
        assert_eq!(stats.forwarded, 1);
        assert_eq!(stats.accepted, 0);
    }
}

#[test]
fn pipelining_is_never_a_second_dispatch_and_guest_header_bytes_stay_in_body() {
    let directory = Directory::new();
    let listener = UnixListener::bind(directory.socket()).unwrap();
    let mut ingress = Ingress::bind(
        &directory.socket(),
        binding(std::process::id()),
        "alpha.test",
    )
    .unwrap();
    let worker = thread::spawn(move || {
        let mut s = accept(&listener);
        app(&mut s);
        frame::send(
            &mut s,
            &AppReply {
                version: 1,
                body: "HTTP/1.1 101 Switching Protocols\r\nLocation: http://other\r\n\r\n".into(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
        listener
    });
    let response = exchange(ingress.address(), &[http(b"one"), http(b"two")].concat());
    assert!(response.starts_with(b"HTTP/1.1 200 OK"));
    let head = response.as_slice();
    let split = head.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    assert!(!head[..split].windows(8).any(|w| w == b"Location"));
    no_connection(&worker.join().unwrap());
    assert_eq!(ingress.close().unwrap().forwarded, 1);
}
