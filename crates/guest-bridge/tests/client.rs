#![cfg(unix)]
#![forbid(unsafe_code)]
use sovereign_guest_bridge::exchange_connected;
use sovereign_protocol::{Reply, Request, VERSION, encode_reply, frame};
use std::{
    io::{self, Read, Write},
    net::Shutdown,
    os::unix::net::UnixStream,
    thread,
    time::{Duration, Instant},
};

fn request() -> Request {
    Request {
        version: VERSION,
        principal: "alpha".into(),
        cid: 3,
        message: "hello".into(),
    }
}
fn reply() -> Reply {
    Reply {
        version: VERSION,
        instance: "alpha".into(),
        generation: "a".repeat(32),
        message: "hello".into(),
    }
}
fn run(bytes: Vec<u8>) -> io::Result<Reply> {
    let (client, mut peer) = UnixStream::pair().unwrap();
    let worker = thread::spawn(move || {
        let _ = frame::receive(&mut peer, frame::TIMEOUT);
        let _ = peer.write_all(&bytes);
        // Retain the read half until the client finishes. Darwin rejects later
        // timeout sockopts after a full peer close, even with buffered data.
        // Half-close still delivers EOF for genuinely truncated responses.
        // receive() left a read timeout of at most TIMEOUT on this peer.
        let _ = peer.shutdown(Shutdown::Write);
        let _ = peer.read(&mut [0]);
    });
    let result = exchange_connected(client, &request());
    worker.join().unwrap();
    result
}
fn wire(bytes: &[u8]) -> Vec<u8> {
    let mut data = (bytes.len() as u32).to_be_bytes().to_vec();
    data.extend_from_slice(bytes);
    data
}

#[test]
fn bounded_exchange_succeeds_without_reusing_a_connection() {
    assert_eq!(
        run(wire(&encode_reply(&reply()).unwrap())).unwrap(),
        reply()
    );
}

#[test]
fn response_length_and_truncation_fail() {
    for bytes in [
        0u32.to_be_bytes().to_vec(),
        1025u32.to_be_bytes().to_vec(),
        u32::MAX.to_be_bytes().to_vec(),
        vec![0, 0],
        vec![0, 0, 0, 20, b'{'],
    ] {
        assert!(run(bytes).is_err());
    }
}

#[test]
fn response_version_schema_identity_and_denial_are_checked() {
    for mutation in ["version", "identity", "message", "unknown"] {
        let mut value = serde_json::to_value(reply()).unwrap();
        match mutation {
            "version" => value["version"] = 2.into(),
            "identity" => value["instance"] = "beta".into(),
            "message" => value["message"] = "other".into(),
            _ => value["grant"] = true.into(),
        }
        assert!(run(wire(&serde_json::to_vec(&value).unwrap())).is_err());
    }
    assert_eq!(
        run(wire(b"DENIED")).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[test]
fn trickled_response_cannot_extend_whole_frame_deadline() {
    let (client, mut peer) = UnixStream::pair().unwrap();
    let worker = thread::spawn(move || {
        frame::receive(&mut peer, frame::TIMEOUT).unwrap();
        for byte in wire(&encode_reply(&reply()).unwrap()) {
            if peer.write_all(&[byte]).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(30));
        }
    });
    let start = Instant::now();
    let error = exchange_connected(client, &request()).unwrap_err();
    assert!(matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ));
    assert!(start.elapsed() < Duration::from_secs(2));
    worker.join().unwrap();
}

#[test]
fn invalid_local_request_sends_no_bytes() {
    let (client, mut peer) = UnixStream::pair().unwrap();
    let mut invalid = request();
    invalid.version = 2;
    assert!(exchange_connected(client, &invalid).is_err());
    let mut byte = [0];
    assert_eq!(std::io::Read::read(&mut peer, &mut byte).unwrap(), 0);
}
