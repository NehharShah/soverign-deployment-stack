//! Bounded local HTTP ingress to a single host-bound guest application endpoint.
//! No HTTP header, path, body or guest response can select a transport destination.
use crate::Binding;
use nix::{
    errno::Errno,
    poll::{PollFd, PollFlags, PollTimeout, poll},
    sys::socket::{self, AddressFamily, SockFlag, SockType, UnixAddr, sockopt},
};
use serde::Serialize;
use sovereign::authority::Workload;
use sovereign_protocol::{
    frame,
    ingress::{APP_PORT, AppReply, AppRequest, MAX_BODY},
};
use std::{
    fs,
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    os::{
        fd::{AsFd, AsRawFd},
        unix::{
            fs::{FileTypeExt, MetadataExt},
            net::UnixStream,
        },
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const MAX_HEADERS: usize = 2048;
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid ingress request or endpoint",
    )
}
fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

fn request(client: &mut TcpStream, host: &str) -> io::Result<Vec<u8>> {
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut bytes = Vec::with_capacity(MAX_HEADERS);
    while !bytes.ends_with(b"\r\n\r\n") {
        if bytes.len() == MAX_HEADERS {
            return Err(invalid());
        }
        client.set_read_timeout(Some(remaining(deadline)?))?;
        let mut byte = [0];
        client.read_exact(&mut byte)?;
        bytes.push(byte[0]);
    }
    // httparse handles HTTP syntax; this experiment accepts one literal target.
    // No normalization, absolute-form URI, query, whitespace or protocol upgrade.
    if !bytes.starts_with(b"POST /echo HTTP/1.1\r\n") {
        return Err(invalid());
    }
    let mut headers = [httparse::EMPTY_HEADER; 8];
    let mut parsed = httparse::Request::new(&mut headers);
    if parsed.parse(&bytes).map_err(|_| invalid())? != httparse::Status::Complete(bytes.len())
        || parsed.method != Some("POST")
        || parsed.path != Some("/echo")
        || parsed.version != Some(1)
    {
        return Err(invalid());
    }
    let mut seen_host = false;
    let mut length = None;
    let mut content_type = false;
    for header in parsed.headers {
        match header.name.to_ascii_lowercase().as_str() {
            "host" if !seen_host && header.value == host.as_bytes() => seen_host = true,
            "content-length" if length.is_none() => {
                let value = std::str::from_utf8(header.value).map_err(|_| invalid())?;
                if value.is_empty()
                    || !value.bytes().all(|b| b.is_ascii_digit())
                    || (value.len() > 1 && value.starts_with('0'))
                {
                    return Err(invalid());
                }
                let size: usize = value.parse().map_err(|_| invalid())?;
                if size > MAX_BODY {
                    return Err(invalid());
                }
                length = Some(size);
            }
            "content-type" if !content_type && header.value == b"application/octet-stream" => {
                content_type = true
            }
            _ => return Err(invalid()),
        }
    }
    if !seen_host {
        return Err(invalid());
    }
    let mut body = vec![0; length.ok_or_else(invalid)?];
    let mut pending = body.as_mut_slice();
    while !pending.is_empty() {
        client.set_read_timeout(Some(remaining(deadline)?))?;
        let size = client.read(pending)?;
        if size == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        pending = &mut pending[size..];
    }
    AppRequest {
        version: 1,
        body: String::from_utf8(body).map_err(|_| invalid())?,
    }
    .encode()
}

fn connect(path: &Path) -> io::Result<UnixStream> {
    let deadline = Instant::now() + Duration::from_millis(250);
    let fd = socket::socket(
        AddressFamily::Unix,
        SockType::Stream,
        SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
        None,
    )?;
    match socket::connect(fd.as_raw_fd(), &UnixAddr::new(path)?) {
        Ok(()) => {}
        Err(Errno::EINPROGRESS) => loop {
            let mut descriptors = [PollFd::new(fd.as_fd(), PollFlags::POLLOUT)];
            match poll(
                &mut descriptors,
                PollTimeout::try_from(remaining(deadline)?).map_err(io::Error::other)?,
            ) {
                Ok(0) | Err(Errno::EINTR) => continue,
                Ok(_) => {
                    let error = socket::getsockopt(&fd, sockopt::SocketError)?;
                    if error != 0 {
                        return Err(io::Error::from_raw_os_error(error));
                    }
                    socket::getpeername::<UnixAddr>(fd.as_raw_fd())?;
                    break;
                }
                Err(error) => return Err(error.into()),
            }
        },
        Err(error) => return Err(error.into()),
    }
    remaining(deadline)?;
    let stream = UnixStream::from(fd);
    stream.set_nonblocking(false)?;
    Ok(stream)
}

struct Route {
    path: PathBuf,
    inode: (u64, u64),
    binding: Binding,
    host: String,
}
impl Route {
    fn intact(&self) -> bool {
        fs::symlink_metadata(&self.path).is_ok_and(|m| {
            m.file_type().is_socket()
                && m.uid() == self.binding.uid
                && (m.dev(), m.ino()) == self.inode
        }) && self.binding.live()
    }
    fn forward(&self, bytes: &[u8], stats: &mut Stats) -> io::Result<Vec<u8>> {
        if !self.intact() {
            return Err(invalid());
        }
        let mut stream = connect(&self.path)?;
        if !self.binding.matches(&stream) || !self.intact() {
            return Err(invalid());
        }
        let deadline = Instant::now() + Duration::from_millis(500);
        stream.set_write_timeout(Some(remaining(deadline)?))?;
        // This command is host-owned and cannot be constructed from HTTP bytes.
        stream.write_all(format!("CONNECT {APP_PORT}\n").as_bytes())?;
        let mut ack = Vec::new();
        while !ack.ends_with(b"\n") {
            if ack.len() == 32 {
                return Err(invalid());
            }
            stream.set_read_timeout(Some(remaining(deadline)?))?;
            let mut byte = [0];
            stream.read_exact(&mut byte)?;
            ack.push(byte[0]);
        }
        let port = ack
            .strip_prefix(b"OK ")
            .and_then(|s| s.strip_suffix(b"\n"))
            .ok_or_else(invalid)?;
        if port.is_empty()
            || !port.iter().all(u8::is_ascii_digit)
            || std::str::from_utf8(port)
                .map_err(|_| invalid())?
                .parse::<u32>()
                .map_err(|_| invalid())?
                == 0
            || !self.intact()
        {
            return Err(invalid());
        }
        stats.forwarded += 1;
        frame::send(&mut stream, bytes)?;
        Ok(
            AppReply::decode(&frame::receive(&mut stream, frame::TIMEOUT)?)?
                .body
                .into_bytes(),
        )
    }
}

fn respond(stream: &mut TcpStream, status: &str, body: &[u8]) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut response = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
    response.extend_from_slice(body);
    let mut pending = response.as_slice();
    while !pending.is_empty() {
        stream.set_write_timeout(Some(remaining(deadline)?))?;
        let size = stream.write(pending)?;
        if size == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        pending = &pending[size..];
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct Stats {
    pub accepted: u64,
    pub rejected: u64,
    /// Admitted app-frame send attempts, not a count of committed app effects.
    pub forwarded: u64,
    pub failed: u64,
    pub revoked: bool,
}
#[derive(Default)]
struct State {
    stats: Stats,
    current: Option<TcpStream>,
}
fn locked(state: &Mutex<State>) -> io::Result<MutexGuard<'_, State>> {
    state
        .lock()
        .map_err(|_| io::Error::other("ingress state poisoned"))
}

/// One loopback listener, one worker, one fixed guest application route. Trusted
/// callers must own the private VMM socket parent and establish the VMM binding.
pub struct Ingress {
    address: SocketAddr,
    generation: String,
    state: Arc<Mutex<State>>,
    worker: Option<JoinHandle<io::Result<()>>>,
    failure: Option<String>,
}
impl Ingress {
    pub fn bind(vmm_socket: &Path, binding: Binding, host: &str) -> io::Result<Self> {
        Workload::new(host).map_err(|_| invalid())?;
        let meta = fs::symlink_metadata(vmm_socket)?;
        if !meta.file_type().is_socket() || meta.uid() != binding.uid || !binding.live() {
            return Err(invalid());
        }
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let state = Arc::new(Mutex::new(State::default()));
        let address = listener.local_addr()?;
        let generation = binding.generation().to_owned();
        let route = Route {
            path: vmm_socket.into(),
            inode: (meta.dev(), meta.ino()),
            binding,
            host: host.into(),
        };
        let worker_state = Arc::clone(&state);
        let worker = thread::Builder::new()
            .name("host-ingress".into())
            .spawn(move || serve(listener, route, worker_state))?;
        Ok(Self {
            address,
            generation,
            state,
            worker: Some(worker),
            failure: None,
        })
    }
    pub fn address(&self) -> SocketAddr {
        self.address
    }
    pub fn generation(&self) -> &str {
        &self.generation
    }
    pub fn stats(&self) -> io::Result<Stats> {
        let state = locked(&self.state)?;
        if !state.stats.revoked && self.worker.as_ref().is_some_and(|w| w.is_finished()) {
            return Err(io::Error::other("ingress worker exited"));
        }
        Ok(state.stats)
    }
    /// New admission stops at the revocation lock. Bounded admitted work may
    /// complete first; effects and previously sent response bytes are irreversible.
    pub fn close(&mut self) -> io::Result<Stats> {
        {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            state.stats.revoked = true;
            if let Some(client) = state.current.take() {
                let _ = client.shutdown(Shutdown::Both);
            }
        }
        if let Some(worker) = self.worker.take() {
            match worker.join() {
                Ok(Ok(())) => {}
                Ok(Err(e)) => self.failure = Some(e.to_string()),
                Err(_) => self.failure = Some("ingress worker panicked".into()),
            }
        }
        if let Some(error) = &self.failure {
            return Err(io::Error::other(error.clone()));
        }
        self.stats()
    }
}
impl Drop for Ingress {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

fn serve(listener: TcpListener, route: Route, state: Arc<Mutex<State>>) -> io::Result<()> {
    while !locked(&state)?.stats.revoked {
        let (mut client, _) = match listener.accept() {
            Ok(value) => value,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
                continue;
            }
            Err(e) => return Err(e),
        };
        {
            let mut state = locked(&state)?;
            if state.stats.revoked {
                break;
            }
            state.current = Some(client.try_clone()?);
        }
        let parsed = request(&mut client, &route.host);
        let mut state = locked(&state)?;
        if state.stats.revoked {
            break;
        }
        match parsed {
            Err(_) => {
                state.stats.rejected += 1;
                let _ = respond(&mut client, "400 Bad Request", b"REJECTED");
            }
            Ok(bytes) => match route.forward(&bytes, &mut state.stats) {
                Ok(body) => {
                    if respond(&mut client, "200 OK", &body).is_ok() {
                        state.stats.accepted += 1;
                    } else {
                        state.stats.failed += 1;
                    }
                }
                Err(_) => {
                    state.stats.failed += 1;
                    let _ = respond(&mut client, "502 Bad Gateway", b"FAILED");
                }
            },
        }
        state.current = None;
        // No keepalive, upgrades, retries or second request on this connection.
    }
    Ok(())
}
