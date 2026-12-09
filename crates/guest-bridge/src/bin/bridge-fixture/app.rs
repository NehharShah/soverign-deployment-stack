//! Untrusted guest app and deliberate hostile response modes, for experiments only.
use sovereign_protocol::{
    frame,
    ingress::{APP_PORT, AppReply, AppRequest},
};
use std::{
    io::{self, Read, Write},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};
use vsock::VsockListener;

/// Path of the sentinel that a successful in-guest RCE (issue #17) writes to the
/// disposable scratch tmpfs. The harness reads it back over the control channel.
const SENTINEL: &str = "/scratch/rce-sentinel";

/// Trail capacity: the most recent request records kept for the replacement-suite
/// arithmetic (issue #192). Six entries fit the 1 KiB control-frame bound for
/// the suite's printable bodies; a body whose prefix carries many control
/// characters escapes larger and degrades the diagnostic into a loud
/// control-response error, never a false pass.
const TRAIL_LEN: usize = 6;
/// Trail bodies are kept to this many leading characters; the replacement suite's
/// planned bodies differ within the prefix, so identity survives truncation.
const TRAIL_BODY: usize = 64;

/// One guest-app request record: arrival sequence, the (truncated) request body
/// and the handling outcome. Fixture diagnostics only, exposed through the
/// read-only `trail` control; the app still self-reports nothing about identity.
struct Step {
    seq: u64,
    body: String,
    outcome: &'static str,
}

#[derive(Default)]
pub struct State {
    mode: String,
    // Selected PHP fixture script path (empty = plain Rust echo app). When set, each
    // request body is handed to `/bin/php <fixture>` so a real interpreter runs.
    fixture: String,
    // Selected CGI interpreter path (empty = CGI serving off). When set, each request
    // is served as a CGI transaction by the scenario application (issue #209): the
    // body's first line is the CGI query string — the exact entry point
    // CVE-2012-1823 abuses — and the remainder is the request's stdin.
    cgi: String,
    // Active deployment profile for CGI transactions (issue #210 Gate 2):
    // "A" = conventional (interpreter as root, full namespaces, writable rootfs),
    // "B" = the existing-tools composition (per-transaction mount+net namespace,
    // read-only rootfs, tmpfs scratch, unprivileged uid), "" = plain CGI serving
    // (the Sovereign profile's own guest app surface, measured by issue-209).
    profile: String,
    connections: u64,
    requests: u64,
    last: String,
    seq: u64,
    trail: std::collections::VecDeque<Step>,
}
pub type App = Arc<Mutex<State>>;

impl State {
    /// Record one accepted request; keeps the newest [`TRAIL_LEN`] entries and
    /// returns the record's sequence for the later outcome update.
    fn step(&mut self, body: String, outcome: &'static str) -> u64 {
        self.seq += 1;
        self.trail.push_back(Step {
            seq: self.seq,
            body,
            outcome,
        });
        while self.trail.len() > TRAIL_LEN {
            self.trail.pop_front();
        }
        self.seq
    }

    fn settle(&mut self, seq: u64, outcome: &'static str) {
        if let Some(step) = self.trail.iter_mut().rev().find(|step| step.seq == seq) {
            step.outcome = outcome;
        }
    }
}

/// Hard wall-clock budget for one PHP fixture request, including reading its output.
const PHP_DEADLINE: Duration = Duration::from_secs(4);
/// Extra time allowed to reap a killed interpreter before it is abandoned.
const PHP_REAP_GRACE: Duration = Duration::from_secs(1);
/// Minimum time to wait for the output reader once the interpreter has exited.
const PHP_OUTPUT_GRACE: Duration = Duration::from_millis(250);

/// Kill the child and reap it, waiting at most [`PHP_REAP_GRACE`]. Used on every error
/// path so an attacker-controlled interpreter is never left unreaped or waited on forever.
fn terminate(child: &mut Child) -> io::Result<()> {
    // Already-exited children make kill fail; reaping below is what matters.
    let _ = child.kill();
    let deadline = Instant::now() + PHP_REAP_GRACE;
    loop {
        if child.try_wait()?.is_some() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        thread::sleep(Duration::from_millis(5));
    }
}

/// Execute the deliberately vulnerable (or patched) PHP fixture against one request
/// body and return its bounded stdout. The entire guest is untrusted. This bounds the
/// fixture's output (at most `MAX_BODY` bytes are kept) and the time the single app
/// thread can spend on one request: the interpreter gets `PHP_DEADLINE`, is then killed
/// and reaped for at most `PHP_REAP_GRACE`, and its stdout is drained by a separate
/// thread that is awaited only until the deadline. A descendant that keeps the stdout
/// pipe open therefore cannot hold the app thread; the blocked reader thread is
/// abandoned. A child that cannot be reaped within the grace period (for example
/// uninterruptible kernel state) is likewise abandoned rather than waited on.
fn run_php(script: &str, body: &[u8]) -> io::Result<String> {
    let mut child = Command::new("/bin/php")
        .arg(script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let result = drive_php(&mut child, body);
    if result.is_err() {
        let _ = terminate(&mut child);
    }
    result
}

fn drive_php(child: &mut Child, body: &[u8]) -> io::Result<String> {
    let deadline = Instant::now() + PHP_DEADLINE;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing php stdout"))?;
    let mut stderr_handle = child.stderr.take();
    let stderr_thread = thread::Builder::new()
        .name("fixture-php-stderr".into())
        .spawn(move || {
            let mut bytes = Vec::new();
            if let Some(handle) = stderr_handle.as_mut() {
                let _ = handle.read_to_end(&mut bytes);
            }
            bytes
        })?;
    let (sender, receiver) = mpsc::channel();
    thread::Builder::new()
        .name("fixture-php-output".into())
        .spawn(move || {
            let mut output = Vec::new();
            let read = stdout
                .take(sovereign_protocol::ingress::MAX_BODY as u64 + 1)
                .read_to_end(&mut output)
                .map(|_| output);
            let _ = sender.send(read);
        })?;
    // Writing then dropping stdin closes the pipe so the script's stdin read ends.
    child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("missing php stdin"))?
        .write_all(body)?;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        thread::sleep(Duration::from_millis(5));
    };
    let wait = deadline
        .saturating_duration_since(Instant::now())
        .max(PHP_OUTPUT_GRACE);
    let output = receiver
        .recv_timeout(wait)
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    let stderr_bytes = stderr_thread.join().unwrap_or_else(|_| b"lost".to_vec());
    if !status.success() || output.len() > sovereign_protocol::ingress::MAX_BODY {
        // The exit code and the captured streams are the fixture's only
        // in-guest diagnostic shape: the message reaches the harness over
        // the read-only `last-error` control (issue #209's silent-255).
        return Err(io::Error::other(format!(
            "php exit={:?} stderr={:?} stdout={:?}",
            status.code(),
            String::from_utf8_lossy(&stderr_bytes)
                .chars()
                .take(160)
                .collect::<String>(),
            String::from_utf8_lossy(&output)
                .chars()
                .take(120)
                .collect::<String>(),
        )));
    }
    String::from_utf8(output).map_err(io::Error::other)
}

/// RFC 3875 CGI dispatch: the server passes the URL-decoded query string to
/// the interpreter's argv (mod_cgi splits the decoded query on whitespace).
/// This is the historical path CVE-2012-1823 reaches php_getopt through; an
/// argv-less, QUERY_STRING-only invocation never enters the vulnerable getopt
/// pass at all (observed 2026-12-09: app-ok with the exploit query in env).
fn cgi_query_tokens(query: &str) -> Vec<String> {
    let mut out = String::with_capacity(query.len());
    let bytes = query.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        match byte {
            b'+' => {
                out.push(' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                let high = (bytes[index + 1] as char).to_digit(16);
                let low = (bytes[index + 2] as char).to_digit(16);
                match (high, low) {
                    (Some(high), Some(low)) => {
                        // whole-byte percent escapes are valid CGI data; the
                        // resulting byte is kept ASCII-only for the token path
                        let decoded = (high * 16 + low) as u8;
                        match decoded {
                            0x20..=0x7e => out.push(decoded as char),
                            _ => {
                                // non-printable byte: keep the raw encoding,
                                // the interpreter cannot mean one anyway
                                out.push('%');
                                out.push(bytes[index + 1] as char);
                                out.push(bytes[index + 2] as char);
                            }
                        }
                        index += 3;
                    }
                    _ => {
                        out.push('%');
                        index += 1;
                    }
                }
            }
            byte if byte.is_ascii_graphic() || byte == b' ' => {
                out.push(byte as char);
                index += 1;
            }
            _ => {
                index += 1;
            }
        }
    }
    out.split_whitespace().map(str::to_owned).collect()
}

/// Serve one request as a CGI transaction with the scenario application
/// (issue #209). The CGI environment is fixed except for the two values the
/// wire request legitimately varies: QUERY_STRING is the body's first line and
/// the remainder is stdin. The CVE-2012-1823 family enters exactly here — a
/// query string starting with "-" re-enters the interpreter as arguments — so
/// the vulnerable and the patched interpreters observe byte-identical
/// transactions. CGI responses carry headers; everything after the first blank
/// line is the body, truncated to the MAX_BODY wire bound.
/// Quote one token for the busybox sh -c inner command line: single quotes
/// escape everything but the quote itself.
fn sh_quote(token: &str) -> String {
    if token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-_./:=@%+".contains(&b))
    {
        return token.to_owned();
    }
    format!("'{}'", token.replace('\'', "'\\''"))
}

fn run_cgi(interpreter: &str, script: &str, profile: &str, request: &[u8]) -> io::Result<String> {
    let split = request
        .iter()
        .position(|b| *b == b'\n')
        .ok_or_else(|| io::Error::other("cgi request carries no query line"))?;
    let query = std::str::from_utf8(&request[..split])
        .map_err(|_| io::Error::other("query line is not UTF-8"))?;
    let query = query.strip_suffix('\r').unwrap_or(query);
    if query.len() > sovereign_protocol::ingress::MAX_BODY {
        return Err(io::Error::other("cgi query exceeds the wire bound"));
    }
    let stdin_bytes = &request[split + 1..];
    // Note the identical transaction contract: QUERY_STRING is always the first
    // line and the remainder is stdin, for every profile — the boundary is ONLY
    // the spawning environment (issue #210).
    let mut command = match profile {
        // Profile B: the existing-tools composition. Every transaction's
        // interpreter runs in a fresh mount+network namespace (the fresh netns
        // has no interface at all — egress is denied by nonexistence, which the
        // external-litmus probe observes), the rootfs is re-mounted read-only
        // inside that namespace, /scratch is a private writable tmpfs (the same
        // path the exploit transaction targets), and the interpreter runs as an
        // unallocated non-root uid. The private uid is numeric because the
        // pinned busybox image ships no /etc/passwd.
        "B" => {
            let mut payload = format!(
                "mount --bind / / && mount -o remount,ro,bind / && \
                 mount -t tmpfs tmpfs /scratch && exec busybox setuidgid 10001"
            );
            payload.push(' ');
            payload.push_str(interpreter);
            for token in cgi_query_tokens(query) {
                payload.push_str(&sh_quote(&token));
            }
            payload.push(' ');
            payload.push_str(&sh_quote(script));
            let inner = payload;
            let mut command = Command::new("busybox");
            command
                .arg("unshare")
                .arg("-m")
                .arg("-n")
                .arg("busybox")
                .arg("sh")
                .arg("-c")
                .arg(inner);
            command
        }
        // Profile A: the conventional deployment — same transaction, no
        // composition. The interpreter runs as root with the full namespace
        // set; no filesystem or network boundary exists beyond the image's own.
        "A" | "" => {
            let mut command = Command::new(interpreter);
            command.arg(script);
            command
        }
        other => return Err(io::Error::other(format!("unknown profile: {other}"))),
    };
    // The fixture builds php-cgi with force-cgi-redirect at its source
    // default (enabled): invoked directly it exits 255 with "Security
    // Alert! The PHP CGI cannot be accessed directly". Affected
    // deployments disable it IN CONFIGURATION, identically for every
    // profile (issue #209's silent-255 diagnostic), so the boundary
    // stays the deployment shape, not the transaction.
    command.arg("-d").arg("cgi.force_redirect=0");
    // RFC 3875 dispatch: the decoded query rides argv exactly as the
    // historical affected servers passed it, for every profile. The tokens
    // precede the script so php_getopt consumes the -d pairs (the
    // CVE-2012-1823 path); the script terminates the scan.
    for token in cgi_query_tokens(query) {
        if profile == "B" {
            // the wrapper's inner command already carries the script and
            // the trailing chain would be $0, so tokens ride inner only
        } else {
            command.arg(&token);
        }
    }
    if profile != "B" {
        // The profile-B wrapper's inner command line carries the script
        // itself; the trailing chain below would land as $0 of the inner
        // `sh -c`, so the script arg is added only for the direct paths.
        command.arg(script);
    }
    command
        .env_clear()
        .env("PATH", "/bin")
        .env("GATEWAY_INTERFACE", "CGI/1.1")
        .env("REQUEST_METHOD", "POST")
        .env("SCRIPT_NAME", script)
        // In GATEWAY_INTERFACE mode the CGI SAPI resolves the script from
        // SCRIPT_FILENAME, not argv (issue #209: without it php-cgi exits 255).
        .env("SCRIPT_FILENAME", script)
        .env("TMPDIR", "/tmp")
        .env("CONTENT_LENGTH", stdin_bytes.len().to_string())
        .env("CONTENT_TYPE", "application/x-php")
        .env("QUERY_STRING", query)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        // stderr is captured for the fixture's last-error diagnostic
        // (issue #209/#210: a silent 502 tells the harness nothing about
        // WHY an interpreter failed; the message is read over the
        // read-only `last-error` control and never touches the wire path).
        .stderr(Stdio::piped());
    let mut child = command.spawn()?;
    let stderr = child.stderr.take();
    let result = drive_php(&mut child, stdin_bytes);
    let mut detail = String::new();
    if let Some(mut handle) = stderr {
        let mut text = Vec::new();
        use std::io::Read;
        if handle.read_to_end(&mut text).is_ok() {
            detail = String::from_utf8_lossy(&text).chars().take(200).collect();
        }
    }
    if let Err(error) = &result {
        RECORD_LAST_ERROR
            .lock()
            .map(|mut cell| {
                *cell = format!(
                    "{interpreter}: {error}; exit={:?} stderr={detail}",
                    child.try_wait().ok().flatten().map(|s| s.code())
                )
            })
            .map_err(|_| io::Error::other("poison"))?;
    }
    let output = result?;
    let body = match output.find("\r\n\r\n") {
        Some(index) => output[index + 4..].to_string(),
        None => match output.find("\n\n") {
            Some(index) => output[index + 2..].to_string(),
            None => output,
        },
    };
    Ok(body
        .chars()
        .take(sovereign_protocol::ingress::MAX_BODY)
        .collect())
}

static RECORD_LAST_ERROR: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

pub fn start() -> io::Result<App> {
    let listener = VsockListener::bind_with_cid_port(u32::MAX, APP_PORT)?;
    let state = Arc::new(Mutex::new(State::default()));
    let shared = Arc::clone(&state);
    thread::Builder::new()
        .name("fixture-app".into())
        .spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else {
                    break;
                };
                let _ = (|| -> io::Result<()> {
                    shared
                        .lock()
                        .map_err(|_| io::Error::other("poison"))?
                        .connections += 1;
                    let request = match frame::receive(&mut stream, frame::TIMEOUT)
                        .and_then(|bytes| AppRequest::decode(&bytes))
                    {
                        Ok(request) => request,
                        Err(_) => {
                            let mut state =
                                shared.lock().map_err(|_| io::Error::other("poison"))?;
                            state.step(String::new(), "d");
                            return Err(io::Error::other("invalid app frame"));
                        }
                    };
                    let (mode, fixture, cgi, profile, seq) = {
                        let mut state = shared.lock().map_err(|_| io::Error::other("poison"))?;
                        state.requests += 1;
                        state.last = request.body.clone();
                        let seq = state.step(
                            String::from_utf8_lossy(
                                // Trail truncation: the replacement suite's planned bodies
                                // stay distinct within the prefix (issue #192 diagnostics).
                                // (the cgi interpreter path is read within the same lock)
                                request
                                    .body
                                    .as_bytes()
                                    .get(..TRAIL_BODY)
                                    .unwrap_or(request.body.as_bytes()),
                            )
                            .into_owned(),
                            "d",
                        );
                        (
                            state.mode.clone(),
                            state.fixture.clone(),
                            state.cgi.clone(),
                            state.profile.clone(),
                            seq,
                        )
                    };
                    // When a PHP fixture is selected, a real interpreter processes the
                    // request body outside the lock; the hostile-reply modes below are
                    // the issue-015 Rust echo behaviour, preserved unchanged.
                    if !fixture.is_empty() {
                        let body = match run_php(&fixture, request.body.as_bytes()) {
                            Ok(body) => {
                                shared
                                    .lock()
                                    .map_err(|_| io::Error::other("poison"))?
                                    .settle(seq, "p");
                                body
                            }
                            Err(error) => {
                                shared
                                    .lock()
                                    .map_err(|_| io::Error::other("poison"))?
                                    .settle(seq, "f");
                                return Err(error);
                            }
                        };
                        frame::send(&mut stream, &AppReply { version: 1, body }.encode()?)?;
                        return Ok(());
                    }
                    shared
                        .lock()
                        .map_err(|_| io::Error::other("poison"))?
                        .settle(
                            seq,
                            if mode == "echo" || mode.is_empty() {
                                "e"
                            } else {
                                "m"
                            },
                        );
                    if !cgi.is_empty() {
                        let body = match run_cgi(
                            &cgi,
                            "/bin/scenario.php",
                            &profile,
                            request.body.as_bytes(),
                        ) {
                            Ok(body) => {
                                shared
                                    .lock()
                                    .map_err(|_| io::Error::other("poison"))?
                                    .settle(seq, "p");
                                body
                            }
                            Err(error) => {
                                shared
                                    .lock()
                                    .map_err(|_| io::Error::other("poison"))?
                                    .settle(seq, "f");
                                return Err(error);
                            }
                        };
                        frame::send(&mut stream, &AppReply { version: 1, body }.encode()?)?;
                        return Ok(());
                    }
                    match mode.as_str() {
                        "oversize" => {
                            stream.set_write_timeout(Some(Duration::from_secs(1)))?;
                            stream.write_all(&1025_u32.to_be_bytes())?;
                        }
                        "invalid" => frame::send(&mut stream, b"not json")?,
                        "version" => frame::send(&mut stream, br#"{"version":2,"body":"bad"}"#)?,
                        "headers" => frame::send(
                            &mut stream,
                            br#"{"version":1,"body":"ok","headers":{"Location":"http://other"}}"#,
                        )?,
                        "timeout" => thread::sleep(Duration::from_millis(1300)),
                        _ => frame::send(
                            &mut stream,
                            &AppReply {
                                version: 1,
                                body: request.body,
                            }
                            .encode()?,
                        )?,
                    }
                    Ok(())
                })();
            }
        })?;
    Ok(state)
}

pub fn control(app: &App, bytes: &[u8]) -> io::Result<Vec<u8>> {
    let mut state = app.lock().map_err(|_| io::Error::other("poison"))?;
    match bytes {
        b"stats" => Ok(serde_json::to_vec(
            &serde_json::json!({"connections":state.connections,"requests":state.requests,"last":state.last}),
        )?),
        // Read-only diagnostics for the replacement-suite arithmetic (issue #192):
        // the next arrival sequence and the newest request records as
        // [sequence, truncated body, outcome] triplets, oldest first. Outcomes: d
        // undecodable frame, e echo reply, m hostile-reply mode, p fixture run, f
        // fixture failure — e/m settle when handling reaches the reply, so a
        // reply-write failure keeps that label. Never counts toward `requests`;
        // the wire records are unchanged.
        b"trail" => Ok(serde_json::to_vec(&serde_json::json!({
            "seq": state.seq,
            "e": state.trail.iter()
                .map(|step| (step.seq, step.body.clone(), step.outcome))
                .collect::<Vec<_>>(),
        }))?),
        b"echo" | b"oversize" | b"invalid" | b"version" | b"headers" | b"timeout" => {
            state.mode = std::str::from_utf8(bytes).map_err(io::Error::other)?.into();
            Ok(b"OK".to_vec())
        }
        // Issue #17 controls: select which PHP fixture serves subsequent requests,
        // and read or clear the RCE sentinel on the disposable scratch tmpfs.
        b"php-vuln" => {
            state.fixture = "/bin/vuln.php".into();
            Ok(b"OK".to_vec())
        }
        b"php-safe" => {
            state.fixture = "/bin/safe.php".into();
            Ok(b"OK".to_vec())
        }
        b"php-off" => {
            state.fixture.clear();
            Ok(b"OK".to_vec())
        }
        _ if bytes.starts_with(b"cgi-on ") => {
            let value =
                std::str::from_utf8(&bytes[b"cgi-on ".len()..]).map_err(io::Error::other)?;
            if !value.starts_with('/') || value.contains("..") {
                return Err(io::Error::other("interpreter path must be absolute"));
            }
            state.cgi = value.to_owned();
            Ok(b"OK".to_vec())
        }
        b"cgi-off" => {
            state.cgi.clear();
            Ok(b"OK".to_vec())
        }
        // Issue #210 Gate-2 controls: the same CGI interpreter under the
        // conventional deployment ("A") or the existing-tools composition
        // ("B"); `profile-off` returns to the plain serving surface the
        // Sovereign profile measures through (issue-209 suite).
        _ if bytes.starts_with(b"profile-a ") || bytes.starts_with(b"profile-b ") => {
            let (keyword, value) = {
                let text = std::str::from_utf8(bytes).map_err(io::Error::other)?;
                let (keyword, rest) = text
                    .split_once(' ')
                    .ok_or_else(|| io::Error::other("profile control carries no interpreter"))?;
                (keyword, rest)
            };
            if !value.starts_with('/') || value.contains("..") {
                return Err(io::Error::other("interpreter path must be absolute"));
            }
            state.cgi = value.to_owned();
            state.profile = keyword["profile-".len()..].to_uppercase();
            Ok(b"OK".to_vec())
        }
        b"profile-off" => {
            state.profile.clear();
            Ok(b"OK".to_vec())
        }
        b"last-error" => Ok(RECORD_LAST_ERROR
            .lock()
            .map(|cell| cell.as_bytes().to_vec())
            .unwrap_or_else(|_| b"unavailable".to_vec())),
        b"sentinel" => match std::fs::read(SENTINEL) {
            Ok(bytes) if bytes.len() <= sovereign_protocol::ingress::MAX_BODY => Ok(bytes),
            Ok(_) => Err(io::Error::other("oversized sentinel")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(error) => Err(error),
        },
        b"sentinel-reset" => match std::fs::remove_file(SENTINEL) {
            Ok(()) => Ok(b"OK".to_vec()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(b"OK".to_vec()),
            Err(error) => Err(error),
        },
        _ => Err(io::Error::other("invalid app control")),
    }
}
