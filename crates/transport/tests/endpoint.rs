#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use sovereign_transport::{Binding, Endpoint, frame};
use std::{
    fs,
    io::{self, Write},
    os::unix::{
        fs::{PermissionsExt, symlink},
        net::UnixStream,
    },
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant},
};

static NEXT: AtomicU64 = AtomicU64::new(0);
const VALID: &[u8] = br#"{"version":1,"principal":"alpha","cid":3,"message":"hello"}"#;

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "sv-rust-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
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
    let (stream, _) = UnixStream::pair().unwrap();
    let credentials = getsockopt(&stream, PeerCredentials).unwrap();
    Binding::for_process("alpha".into(), 3, std::process::id(), credentials.uid()).unwrap()
}

fn request(path: &std::path::Path, payload: &[u8]) -> Vec<u8> {
    let mut stream = UnixStream::connect(path).unwrap();
    frame::send(&mut stream, payload).unwrap();
    frame::receive(&mut stream, Duration::from_secs(2)).unwrap()
}

#[test]
fn strict_claims_cannot_select_another_identity_or_route() {
    let directory = Directory::new();
    let mut endpoint = Endpoint::bind(&directory.socket(), binding()).unwrap();
    for bad in [
        br#"{"principal":"alpha","cid":3,"message":"x"}"#.as_slice(),
        br#"{"version":2,"principal":"alpha","cid":3,"message":"x"}"#,
        br#"{"version":1,"version":1,"principal":"alpha","cid":3,"message":"x"}"#,
        br#"{"version":1,"principal":"beta","cid":3,"message":"x"}"#.as_slice(),
        br#"{"version":1,"principal":"alpha","cid":4,"message":"x"}"#,
        br#"{"version":1,"principal":"alpha","cid":true,"message":"x"}"#,
        br#"{"version":1,"principal":"alpha","cid":3.0,"message":"x"}"#,
        br#"{"version":1,"principal":"alpha","cid":3,"message":"x","endpoint":"/other"}"#,
        br#"{"version":1,"principal":"beta","principal":"alpha","cid":3,"message":"x"}"#,
        br#"{"version":1,"principal":"alpha","cid":NaN,"message":"x"}"#,
        br#"{"version":1,"principal":"alpha","cid":3,"message":"\ud800"}"#,
        b"not json",
        b"\xff",
        b"{} {}",
    ] {
        assert_eq!(request(&directory.socket(), bad), b"DENIED");
    }
    let reply: serde_json::Value =
        serde_json::from_slice(&request(&directory.socket(), VALID)).unwrap();
    assert_eq!(
        reply,
        serde_json::json!({"version":1,"instance":"alpha","generation":endpoint.generation(),"message":"hello"})
    );
    assert_eq!(endpoint.close().unwrap().accepted, 1);
}

#[test]
fn message_utf8_and_encoded_response_bounds_are_checked() {
    let directory = Directory::new();
    let mut endpoint = Endpoint::bind(&directory.socket(), binding()).unwrap();
    for (message, denied) in [
        ("x".repeat(512), false),
        ("x".repeat(513), true),
        ("λ".repeat(257), true),
        ("\0".repeat(160), true),
    ] {
        let payload = serde_json::to_vec(
            &serde_json::json!({"version":1,"principal":"alpha","cid":3,"message":message}),
        )
        .unwrap();
        assert!(payload.len() <= frame::MAX_FRAME);
        assert_eq!(request(&directory.socket(), &payload) == b"DENIED", denied);
    }
    assert_eq!(endpoint.close().unwrap().accepted, 1);
}

#[test]
fn size_is_checked_before_allocating_or_reading_a_body() {
    for size in [0_u32, 1025, u32::MAX] {
        let (mut read, mut write) = UnixStream::pair().unwrap();
        write.write_all(&size.to_be_bytes()).unwrap();
        assert_eq!(
            frame::receive(&mut read, Duration::from_secs(1))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }
}

#[test]
fn trickling_header_and_body_share_one_deadline() {
    let (mut read, mut write) = UnixStream::pair().unwrap();
    let worker = thread::spawn(move || {
        for byte in [0, 0, 0, 100]
            .into_iter()
            .chain(std::iter::repeat_n(b'x', 100))
        {
            if write.write_all(&[byte]).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
    });
    let start = Instant::now();
    let error = frame::receive(&mut read, Duration::from_millis(150)).unwrap_err();
    assert!(matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ));
    assert!(start.elapsed() < Duration::from_millis(700));
    drop(read);
    worker.join().unwrap();
}

#[test]
fn revocation_closes_active_channel_and_is_idempotent() {
    let directory = Directory::new();
    let mut endpoint = Endpoint::bind(&directory.socket(), binding()).unwrap();
    let mut client = UnixStream::connect(directory.socket()).unwrap();
    frame::send(&mut client, VALID).unwrap();
    assert_ne!(
        frame::receive(&mut client, frame::TIMEOUT).unwrap(),
        b"DENIED"
    );
    assert!(endpoint.close().unwrap().revoked);
    assert!(frame::receive(&mut client, Duration::from_secs(1)).is_err());
    assert!(!directory.socket().exists());
    assert!(endpoint.close().unwrap().revoked);
}

#[test]
fn wrong_pid_is_denied_before_parsing_claims() {
    let directory = Directory::new();
    let (stream, _) = UnixStream::pair().unwrap();
    let peer = getsockopt(&stream, PeerCredentials).unwrap();
    let identity = Binding::for_process("alpha".into(), 3, 1, peer.uid()).unwrap();
    let mut endpoint = Endpoint::bind(&directory.socket(), identity).unwrap();
    let mut client = UnixStream::connect(directory.socket()).unwrap();
    assert_eq!(
        frame::receive(&mut client, frame::TIMEOUT).unwrap(),
        b"DENIED"
    );
    assert_eq!(endpoint.close().unwrap().accepted, 0);
}

#[test]
fn replacement_path_is_never_unlinked_even_with_a_dangling_symlink() {
    let directory = Directory::new();
    let mut endpoint = Endpoint::bind(&directory.socket(), binding()).unwrap();
    fs::remove_file(directory.socket()).unwrap();
    symlink(directory.0.join("missing"), directory.socket()).unwrap();
    assert!(
        endpoint
            .close()
            .unwrap_err()
            .to_string()
            .contains("was replaced")
    );
    assert!(
        fs::symlink_metadata(directory.socket())
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

#[test]
fn generations_are_fresh_and_existing_paths_are_not_reused() {
    let directory = Directory::new();
    let mut first = Endpoint::bind(&directory.socket(), binding()).unwrap();
    let generation = first.generation().to_owned();
    assert!(Endpoint::bind(&directory.socket(), binding()).is_err());
    assert_ne!(request(&directory.socket(), VALID), b"DENIED");
    first.close().unwrap();
    let mut next = Endpoint::bind(&directory.socket(), binding()).unwrap();
    assert_ne!(next.generation(), generation);
    // Drop of the revoked endpoint must not remove a new listener at the old path.
    drop(first);
    assert_ne!(request(&directory.socket(), VALID), b"DENIED");
    next.close().unwrap();
}
