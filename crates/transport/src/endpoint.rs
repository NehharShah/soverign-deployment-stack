use crate::frame;
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{self, Read},
    net::Shutdown,
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt, chown},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    thread::{self, JoinHandle},
    time::Duration,
};

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn birth(pid: u32) -> io::Result<String> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let fields: Vec<_> = stat
        .rsplit_once(") ")
        .ok_or_else(|| invalid("invalid process stat"))?
        .1
        .split_whitespace()
        .collect();
    if fields.first() == Some(&"Z") {
        return Err(invalid("process is not live"));
    }
    fields
        .get(19)
        .map(|v| (*v).to_owned())
        .ok_or_else(|| invalid("missing process start time"))
}

/// Immutable host-established identity. Claimed CID/principal never select it.
pub struct Binding {
    principal: String,
    cid: u32,
    pid: u32,
    uid: u32,
    birth: String,
    generation: String,
}

impl Binding {
    /// Capture a live VMM's host process identity and a fresh OS-random generation.
    /// The caller must independently establish that this PID/UID belongs to its VMM.
    pub fn for_process(principal: String, cid: u32, pid: u32, uid: u32) -> io::Result<Self> {
        if principal.is_empty() || principal.len() > 64 || !(3..u32::MAX).contains(&cid) {
            return Err(invalid("invalid host binding"));
        }
        let birth = birth(pid)?;
        let mut random = [0; 16];
        File::open("/dev/urandom")?.read_exact(&mut random)?;
        let generation = random.iter().map(|b| format!("{b:02x}")).collect();
        Ok(Self {
            principal,
            cid,
            pid,
            uid,
            birth,
            generation,
        })
    }

    /// Host-generated lifetime identifier, not a credential supplied by the guest.
    pub fn generation(&self) -> &str {
        &self.generation
    }

    fn live(&self) -> bool {
        birth(self.pid).is_ok_and(|b| b == self.birth)
    }

    fn matches(&self, stream: &UnixStream) -> bool {
        getsockopt(stream, PeerCredentials).is_ok_and(|peer| {
            u32::try_from(peer.pid()).ok() == Some(self.pid)
                && peer.uid() == self.uid
                && self.live()
        })
    }

    fn response(&self, bytes: &[u8]) -> io::Result<Vec<u8>> {
        let claim: Claim =
            serde_json::from_slice(bytes).map_err(|_| invalid("invalid request schema"))?;
        if claim.principal != self.principal || claim.cid != self.cid || claim.message.len() > 512 {
            return Err(invalid(
                "claim does not match host binding or message bound",
            ));
        }
        let response = serde_json::to_vec(&Reply {
            instance: &self.principal,
            generation: &self.generation,
            message: &claim.message,
        })?;
        if response.len() > frame::MAX_FRAME {
            return Err(invalid("response exceeds frame limit"));
        }
        Ok(response)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    principal: String,
    cid: u32,
    message: String,
}

#[derive(Serialize)]
struct Reply<'a> {
    instance: &'a str,
    generation: &'a str,
    message: &'a str,
}

/// Counters describe this endpoint only; they do not establish production assurance.
#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct Stats {
    pub accepted: u64,
    pub rejected: u64,
    pub revoked: bool,
}

#[derive(Default)]
struct State {
    stats: Stats,
    current: Option<UnixStream>,
}

fn locked(state: &Mutex<State>) -> io::Result<MutexGuard<'_, State>> {
    state
        .lock()
        .map_err(|_| io::Error::other("endpoint state poisoned"))
}

/// One protected socket and worker. Explicit `close` reports teardown failures;
/// dropping also revokes it. The trusted caller supplies a private parent path.
pub struct Endpoint {
    path: PathBuf,
    identity: (u64, u64),
    generation: String,
    state: Arc<Mutex<State>>,
    worker: Option<JoinHandle<io::Result<()>>>,
    failure: Option<String>,
    owns_path: bool,
}

impl Endpoint {
    /// Bind a fresh path; never reuse/unlink an existing socket to make bind succeed.
    pub fn bind(path: &Path, binding: Binding) -> io::Result<Self> {
        let listener = UnixListener::bind(path)?;
        let metadata = fs::symlink_metadata(path)?;
        let mut endpoint = Self {
            path: path.to_owned(),
            identity: (metadata.dev(), metadata.ino()),
            generation: binding.generation.clone(),
            state: Arc::default(),
            worker: None,
            failure: None,
            owns_path: true,
        };
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        chown(path, Some(binding.uid), None)?;
        listener.set_nonblocking(true)?;
        let state = Arc::clone(&endpoint.state);
        endpoint.worker = Some(
            thread::Builder::new()
                .name("host-transport".into())
                .spawn(move || serve(listener, binding, state))?,
        );
        Ok(endpoint)
    }

    /// Fresh generation attached to all successful replies.
    pub fn generation(&self) -> &str {
        &self.generation
    }

    /// Snapshot counters, failing if the worker exited unexpectedly.
    pub fn stats(&self) -> io::Result<Stats> {
        let state = locked(&self.state)?;
        if !state.stats.revoked && self.worker.as_ref().is_some_and(|w| w.is_finished()) {
            return Err(io::Error::other("endpoint worker exited"));
        }
        Ok(state.stats)
    }

    /// Linearize revocation against sends, shut down the active peer, join the
    /// bounded worker and remove only the socket inode owned by this endpoint.
    pub fn close(&mut self) -> io::Result<Stats> {
        {
            // Recover a poisoned lock for teardown, but still report the failure.
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.stats.revoked = true;
            if let Some(stream) = state.current.take() {
                let _ = stream.shutdown(Shutdown::Both);
            }
        }
        if let Some(worker) = self.worker.take() {
            match worker.join() {
                Ok(Ok(())) => {}
                Ok(Err(error)) => self.failure = Some(error.to_string()),
                Err(_) => self.failure = Some("endpoint worker panicked".into()),
            }
        }
        if std::mem::take(&mut self.owns_path) {
            match fs::symlink_metadata(&self.path) {
                Ok(meta)
                    if meta.file_type().is_socket()
                        && (meta.dev(), meta.ino()) == self.identity =>
                {
                    if let Err(error) = fs::remove_file(&self.path) {
                        self.failure = Some(error.to_string());
                    }
                }
                Ok(_) => {
                    self.failure = Some("endpoint path was replaced; refusing to unlink it".into())
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => self.failure = Some(error.to_string()),
            }
        }
        if let Some(error) = &self.failure {
            return Err(io::Error::other(error.clone()));
        }
        self.stats()
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

fn serve(listener: UnixListener, binding: Binding, state: Arc<Mutex<State>>) -> io::Result<()> {
    while !locked(&state)?.stats.revoked {
        let (mut client, _) = match listener.accept() {
            Ok(peer) => peer,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
                continue;
            }
            Err(error) => return Err(error),
        };
        {
            let mut state = locked(&state)?;
            if state.stats.revoked {
                break;
            }
            state.current = Some(client.try_clone()?);
        }
        if !binding.matches(&client) {
            locked(&state)?.stats.rejected += 1;
            let _ = frame::send(&mut client, b"DENIED");
        } else {
            while !locked(&state)?.stats.revoked {
                let response = frame::receive(&mut client, frame::TIMEOUT)
                    .and_then(|bytes| binding.response(&bytes));
                match response {
                    Ok(response) => {
                        let mut state = locked(&state)?;
                        if state.stats.revoked || !binding.live() {
                            break;
                        }
                        if frame::send(&mut client, &response).is_err() {
                            break;
                        }
                        state.stats.accepted += 1;
                    }
                    Err(error) => {
                        if matches!(
                            error.kind(),
                            io::ErrorKind::InvalidData
                                | io::ErrorKind::TimedOut
                                | io::ErrorKind::WouldBlock
                        ) {
                            locked(&state)?.stats.rejected += 1;
                            let _ = frame::send(&mut client, b"DENIED");
                        }
                        break;
                    }
                }
            }
        }
        locked(&state)?.current = None;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uid_and_process_birth_are_independent_binding_checks() {
        let (client, _) = UnixStream::pair().unwrap();
        let peer = getsockopt(&client, PeerCredentials).unwrap();
        let mut binding =
            Binding::for_process("alpha".into(), 3, std::process::id(), peer.uid()).unwrap();
        assert!(binding.matches(&client));
        binding.uid = peer.uid().wrapping_add(1);
        assert!(!binding.matches(&client));
        binding.uid = peer.uid();
        binding.birth.push('0');
        assert!(!binding.matches(&client));
    }

    #[test]
    fn exited_process_cannot_keep_a_live_binding() {
        let mut child = std::process::Command::new("sleep")
            .arg("10")
            .spawn()
            .unwrap();
        let binding = Binding::for_process("alpha".into(), 3, child.id(), 0).unwrap();
        assert!(binding.live());
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(!binding.live());
    }
}
