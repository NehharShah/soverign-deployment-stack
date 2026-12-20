//! Untrusted guest app and deliberate hostile response modes, for experiments only.
use sovereign_protocol::{
    frame,
    ingress::{APP_PORT, AppReply, AppRequest},
};
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream},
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
    // Guest-local TCP bridge target port (issue #212): when set, each request body
    // is dialled as raw bytes to 127.0.0.1 on the armed port inside the guest and the service's
    // reply bytes (bounded) ride the reply frame back. The host is fixed to the
    // guest's own loopback: the bridge never dials anything outside the guest.
    tcp_port: String,
    // One detached guest daemon armed via the `daemon-on` control (issue #212),
    // for example /bin/httpd or /bin/redis-server. The child handle is kept so
    // `daemon-off` can kill it; the daemon itself stays out of request handling.
    daemon: Option<Child>,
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

/// URL-decode one CGI argv token ('+' is the query separator handled by the
/// caller; %xx pairs decode to their byte). Invalid escapes pass through.
fn decode_cgi_token(token: &str) -> String {
    let bytes = token.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() + 1 {
            let high = (bytes.get(index + 1).and_then(|b| (*b as char).to_digit(16))).unwrap_or(99);
            let low = (bytes.get(index + 2).and_then(|b| (*b as char).to_digit(16))).unwrap_or(99);
            if high != 99 && low != 99 {
                out.push((high * 16 + low) as u8);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Drive one CGI transaction with full failure visibility (issue #209): the
/// exit status is kept separate from the output-size rule and both stdout and
/// the caller-captured stderr feed the diagnostics reply, unlike the shared
/// fixture driver above which collapses every failure to one string.
fn drive_cgi(child: &mut Child, stdin_bytes: &[u8]) -> io::Result<String> {
    let deadline = Instant::now() + PHP_DEADLINE;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing php stdout"))?;
    let (sender, receiver) = mpsc::channel();
    thread::Builder::new()
        .name("fixture-cgi-output".into())
        .spawn(move || {
            let mut output = Vec::new();
            let read = stdout
                .take(sovereign_protocol::ingress::MAX_BODY as u64 + 4096)
                .read_to_end(&mut output)
                .map(|_| output);
            let _ = sender.send(read);
        })?;
    child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("missing php stdin"))?
        .write_all(stdin_bytes)?;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        thread::sleep(Duration::from_millis(5));
    };
    let output = match receiver
        .recv_timeout(PHP_OUTPUT_GRACE.max(deadline.saturating_duration_since(Instant::now())))
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(error)) => return Err(error),
        Err(_) => Vec::new(),
    };
    if !status.success() {
        // Compact by design: the diagnostics reply is wire-bound at MAX_BODY
        // and assertion reprs elide 120+ character strings, so the exit code
        // and the lead stdout text sit inside ~119 characters.
        let stdout_text = String::from_utf8_lossy(&output).trim().to_string();
        let excerpt: String = stdout_text.chars().take(100).collect();
        let code = status
            .code()
            .map(|c| c.to_string())
            .unwrap_or_else(|| "signal".into());
        return Err(io::Error::other(format!("cgi:{code}|{excerpt}")));
    }
    if output.len() > sovereign_protocol::ingress::MAX_BODY {
        let stdout_text = String::from_utf8_lossy(&output).trim().to_string();
        let excerpt: String = stdout_text.chars().take(100).collect();
        return Err(io::Error::other(format!(
            "cgi:out:{}|{excerpt}",
            output.len()
        )));
    }
    String::from_utf8(output).map_err(io::Error::other)
}

fn drive_php(child: &mut Child, body: &[u8]) -> io::Result<String> {
    let deadline = Instant::now() + PHP_DEADLINE;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing php stdout"))?;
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
    if !status.success() || output.len() > sovereign_protocol::ingress::MAX_BODY {
        return Err(io::Error::other("php fixture failed or oversized output"));
    }
    String::from_utf8(output).map_err(io::Error::other)
}

/// Serve one request as a CGI transaction with the scenario application
/// (issue #209). The CGI environment is fixed except for the two values the
/// wire request legitimately varies: QUERY_STRING is the body's first line and
/// the remainder is stdin. The CVE-2012-1823 family enters exactly here — a
/// query string starting with "-" re-enters the interpreter as arguments — so
/// the vulnerable and the patched interpreters observe byte-identical
/// transactions. CGI responses carry headers; everything after the first blank
/// line is the body, truncated to the MAX_BODY wire bound.
fn run_cgi(interpreter: &str, script: &str, request: &[u8]) -> io::Result<String> {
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
    // A glibc-built interpreter carries a PT_INTERP reference (for example
    // /lib64/ld-linux-x86-64.so.2) that the guest inventory cannot satisfy, so
    // the armed value may name a staged loader followed by the interpreter;
    // LD_LIBRARY_PATH points the loader at the pinned library set under /lib.
    let mut parts = interpreter.split_whitespace();
    let program = parts
        .next()
        .ok_or_else(|| io::Error::other("cgi interpreter value is empty"))?;
    let mut command = Command::new(program);
    command.args(parts);
    // The RFC 3875 gateway rule the CVE chain runs through (cgi_main.c's own
    // 5.4.3 comment: "apache CGI will pass it to command line"): a query string
    // with no '=' is split on '+' into argv, each token URL-decoded, ahead of
    // the script; a query with '=' stays pure query data.
    if !query.contains('=') {
        for token in query.split('+') {
            command.arg(decode_cgi_token(token));
        }
    }
    command
        .arg(script)
        .env_clear()
        .env("LD_LIBRARY_PATH", "/lib")
        .env("PATH", "/bin")
        .env("GATEWAY_INTERFACE", "CGI/1.1")
        // The CGI SAPI refuses to run unless a web-server redirect variable is
        // present (cgi_main.c: "Security Alert! The PHP CGI cannot be accessed
        // directly."): every real deployment behind Apache sets this, and the
        // CVE presents exactly there, so the fixed environment carries it.
        .env("REDIRECT_STATUS", "200")
        .env("REQUEST_METHOD", "POST")
        .env("SCRIPT_NAME", script)
        // PHP's CGI SAPI resolves the executable request target from
        // SCRIPT_FILENAME (the physical translation of SCRIPT_NAME), not from
        // the URL-space name; without it the interpreter answers "No input
        // file specified.".
        .env("SCRIPT_FILENAME", script)
        .env("CONTENT_LENGTH", stdin_bytes.len().to_string())
        .env("CONTENT_TYPE", "application/x-php")
        .env("QUERY_STRING", query)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn()?;
    // Captured stderr feeds the failure diagnostics below; the reader thread
    // keeps a chatty child from stalling on a full pipe.
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("missing php stderr"))?;
    let stderr_reader = thread::spawn(move || {
        let mut captured = Vec::new();
        let _ = stderr.take(4096).read_to_end(&mut captured);
        captured
    });
    let result = drive_cgi(&mut child, stdin_bytes);
    let output = match result {
        Ok(output) => {
            let _ = stderr_reader.join();
            output
        }
        Err(error) => {
            let _ = terminate(&mut child);
            let captured = stderr_reader.join().unwrap_or_default();
            let _ = child.wait();
            let stderr_text = String::from_utf8_lossy(&captured).trim().to_string();
            let mut message = error.to_string();
            if !stderr_text.is_empty() {
                message.push_str(" || stderr: ");
                message.extend(stderr_text.chars().take(32));
            }
            return Err(io::Error::other(message));
        }
    };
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

/// One guest-local TCP transaction (issue #212): the request body is dialled
/// verbatim to 127.0.0.1 on the armed port and the service's reply bytes ride back. The
/// connection closes when the reply is collected or the read deadline fires —
/// stream servers (redis) keep the connection open, so a partial read is ended
/// by the deadline rather than treated as a failure. Bounded like the other
/// fixtures: at most MAX_BODY bytes are kept, connect/reads never outlive the
/// shared deadline budget. The failure format mirrors `drive_cgi`'s bounded
/// diagnostics so `tcp-error:` replies stay within the MAX_BODY wire bound.
const TCP_DEADLINE: Duration = Duration::from_secs(4);

/// Condense an HTTP-shaped reply to what the MAX_BODY-bounded wire can carry
/// and the probes assert on (issue #212): the status line, the separator, and
/// the body. The scenario servers answer with RFC 7230 header blocks, and a
/// header block alone can exceed MAX_BODY — the pinned httpd's own response
/// headers occupy 131 bytes before the body — so keeping the raw reply made
/// every body arrive past the wire truncation and disguised mod_cgi's body
/// relay as a "header-only 200" (the whole-P2 bytes=128 ratchet, whose stamp
/// ends mid-header at `Content-Type: text/plain\r`). Like `drive_cgi`, the
/// in-guest bridge shapes the reply itself; the middle headers are dropped,
/// never synthesized. A non-HTTP reply (redis) passes through untouched, and
/// any reply whose header block never terminates is also passed through
/// unshaped so the boundaries stay observable.
fn condense_http_reply(reply: Vec<u8>) -> Vec<u8> {
    if !reply.starts_with(b"HTTP/") {
        return reply;
    }
    let Some(header_end) = reply.windows(4).position(|w| w == b"\r\n\r\n") else {
        return reply;
    };
    let status_end = reply
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(reply.len());
    let mut condensed = reply[..status_end].to_vec();
    condensed.extend_from_slice(b"\r\n\r\n");
    condensed.extend_from_slice(&reply[header_end + 4..]);
    condensed
}

fn run_tcp(port: &str, body: &[u8]) -> io::Result<String> {
    let port: u16 = port
        .parse()
        .map_err(|_| io::Error::other("tcp bridge port is not a number"))?;
    // One shared budget for connect + write + read (review finding): the whole
    // transaction never outlives TCP_DEADLINE — per-call timeouts that stack
    // would triple the app thread's envelope.
    let deadline = Instant::now() + TCP_DEADLINE;
    let dial = TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), TCP_DEADLINE)
        .map_err(|error| io::Error::other(format!("tcp:conn:{}", error.kind())));
    // Bounded in-guest trace of the TCP bridge path (issue #212 diagnostics):
    // the harness-captured serial console is the only channel that survives
    // an app-side stall, so each dial step stamps it (port + step + kind).
    fn trace(message: &str) {
        use std::io::Write as _;
        if let Ok(mut console) = std::fs::OpenOptions::new()
            .append(true)
            .open("/dev/console")
        {
            let _ = console.write_all(message.as_bytes());
        }
    }
    let traced_kind = dial.as_ref().map(|_| "ok").unwrap_or("err");
    trace(&format!(
        "SOVEREIGN_212 dial port={port} kind={traced_kind}\n"
    ));
    let mut stream =
        dial.map_err(|error| io::Error::other(format!("tcp:conn:{}", error.kind())))?;
    trace("SOVEREIGN_212 connected\n");
    stream
        .set_write_timeout(Some(deadline.saturating_duration_since(Instant::now())))
        .map_err(|error| io::Error::other(format!("tcp:wtimeout:{}", error.kind())))?;
    stream
        .write_all(body)
        .map_err(|error| io::Error::other(format!("tcp:write:{}", error.kind())))?;
    let mut reply = Vec::new();
    const IDLE_SLICE: Duration = Duration::from_millis(150);
    // Idle quiet-window: a stream server (redis) answers in one segment, but
    // a CGI gateway streams headers first and the body later (observed as a
    // whole-P2 run of done bytes=128 responses: the headers arrived in the
    // first slice and this loop broke on the first idle slice with data
    // buffered, dropping every body). Break only after the connection has
    // been quiet for IDLE_QUIET since the LAST data — never merely because
    // data was seen. The overall transaction deadline is unchanged.
    const IDLE_QUIET: Duration = Duration::from_millis(350);
    let mut last_data = Instant::now();
    loop {
        stream.set_read_timeout(Some(
            IDLE_SLICE.min(deadline.saturating_duration_since(Instant::now())),
        ))?;
        let mut chunk = [0u8; 1024];
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                reply.extend_from_slice(&chunk[..n]);
                last_data = Instant::now();
            }
            // WouldBlock here means: during the idle slice, no NEW bytes
            // arrived. Without any bytes yet the service is still computing,
            // so keep reading until the deadline; with bytes already
            // collected, end only after IDLE_QUIET since the last data —
            // an ended shape, never a failure, and a stream server that
            // never closes cannot hold the app thread beyond the quiet
            // window after its reply.
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                if Instant::now() < deadline && last_data.elapsed() < IDLE_QUIET {
                    continue;
                }
                break;
            }
            Err(error) => return Err(io::Error::other(format!("tcp:read:{}", error.kind()))),
        }
        if reply.len() >= sovereign_protocol::ingress::MAX_BODY {
            // Oversize replies are truncated to the wire bound like the CGI
            // driver; the host asserts on bounded prefixes only.
            break;
        }
        if Instant::now() >= deadline {
            break;
        }
    }
    // The stamp records the RAW reply byte count (pre-truncation) and keeps
    // the wire prefix in `data`, so grading evidence distinguishes a
    // wire-bound prefix from an actually short reply. `data` is the shaped
    // bytes the host received.
    let raw_bytes = reply.len();
    let condense_source = std::mem::take(&mut reply);
    let mut reply = condense_http_reply(condense_source.clone());
    let shaped = raw_bytes != reply.len();
    reply.truncate(sovereign_protocol::ingress::MAX_BODY);
    let reply_text = String::from_utf8_lossy(&reply)
        .escape_debug()
        .take(200)
        .collect::<String>();
    // The RAW prefix is the httpd-side truth (its own advertised
    // Content-Length etc.); the shaped `data` is what the host received.
    let raw_text = String::from_utf8_lossy(&condense_source)
        .escape_debug()
        .take(160)
        .collect::<String>();
    trace(&format!(
        "SOVEREIGN_212 done port={port} raw_bytes={raw_bytes} shaped={shaped} \
         wire={} data={reply_text} raw={raw_text}\n",
        reply.len()
    ));
    Ok(String::from_utf8_lossy(&reply).into_owned())
}

/// Launch one detached guest daemon (issue #212). The fixture's control thread
/// returns immediately; the child is kept in the state so `daemon-off` can kill
/// it. Every daemon inherits the same fixed environment as the CGI fixtures
/// (LD_LIBRARY_PATH=/lib, PATH=/bin) — never anything from the host image.
fn arm_daemon(argv: &str) -> io::Result<Child> {
    // The bring-up ladder needs the armed argv on the console verbatim; a
    // silent whitespace-split here once forced a whole dispatch cycle to be
    // misread (issue #213 P7).
    if let Ok(mut console) = std::fs::OpenOptions::new()
        .append(true)
        .open("/dev/console")
    {
        use std::io::Write as _;
        let _ = write!(console, "arm_daemon: {argv}\n");
    }
    let mut parts = argv.split_whitespace();
    let program = parts
        .next()
        .ok_or_else(|| io::Error::other("daemon argv is empty"))?;
    if !program.starts_with('/') || program.contains("..") {
        return Err(io::Error::other("daemon path must be absolute"));
    }
    let mut command = Command::new(program);
    command.args(parts);
    command.env_clear();
    command.env("LD_LIBRARY_PATH", "/lib");
    command.env("PATH", "/bin:/sbin");
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(daemon_stderr());
    command.spawn()
}

/// One writable in-guest sink for daemon diagnostics (issue #212 ladder).
/// The scenario daemons are buster/glibc ELFs run through the staged loader;
/// when one dies before serving, the host side previously saw silence. The
/// daemon's stderr lands on the SERIAL CONSOLE (the harness captures
/// /dev/console and the KVM job logs it) so a dead daemon's own error text
/// is durable evidence even when the fixture itself is gone; /scratch is
/// the fallback (truncated per arm) for the `daemon-peek` tail, and null
/// stderr is the last resort.
fn daemon_stderr() -> Stdio {
    use std::fs::OpenOptions;
    if let Ok(console) = OpenOptions::new().append(true).open("/dev/console") {
        return Stdio::from(console);
    }
    OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open("/scratch/daemon.err")
        .map(Stdio::from)
        .unwrap_or(Stdio::null())
}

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
                    let (mode, fixture, cgi, tcp_port, seq) = {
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
                            state.tcp_port.clone(),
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
                        let body = match run_cgi(&cgi, "/bin/scenario.php", request.body.as_bytes())
                        {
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
                                // A CGI failure is a scenario-diagnostics reply, not a
                                // dropped connection: the witnessed body carries the
                                // truncated error for host-side scrutiny.
                                format!("cgi-error: {error}")
                                    .chars()
                                    .take(sovereign_protocol::ingress::MAX_BODY)
                                    .collect()
                            }
                        };
                        frame::send(&mut stream, &AppReply { version: 1, body }.encode()?)?;
                        return Ok(());
                    }
                    // The guest-local TCP bridge (issue #212): the request body is
                    // dialled to the armed loopback service; a failure is a bounded
                    // diagnostics reply, not a dropped connection.
                    if !tcp_port.is_empty() {
                        let body = match run_tcp(&tcp_port, request.body.as_bytes()) {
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
                                format!("tcp-error: {error}")
                                    .chars()
                                    .take(sovereign_protocol::ingress::MAX_BODY)
                                    .collect()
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
        // Issue #212 controls: arm the guest-local TCP bridge (a decimal port;
        // the dials are always 127.0.0.1 — nothing outside the guest is reachable)
        // and start or kill the one scenario daemon.
        _ if bytes.starts_with(b"tcp-on ") => {
            let port = std::str::from_utf8(&bytes[b"tcp-on ".len()..]).map_err(io::Error::other)?;
            if port.is_empty()
                || port.len() > 5
                || !port.bytes().all(|b| b.is_ascii_digit())
                || port.parse::<u16>().unwrap_or(0) == 0
            {
                return Err(io::Error::other("tcp bridge port must be 1-65535"));
            }
            state.tcp_port = port.to_owned();
            Ok(b"OK".to_vec())
        }
        b"tcp-off" => {
            state.tcp_port.clear();
            Ok(b"OK".to_vec())
        }
        _ if bytes.starts_with(b"daemon-on ") => {
            if state.daemon.is_some() {
                return Err(io::Error::other("daemon already armed"));
            }
            let argv =
                std::str::from_utf8(&bytes[b"daemon-on ".len()..]).map_err(io::Error::other)?;
            state.daemon = Some(arm_daemon(argv)?);
            Ok(b"OK".to_vec())
        }
        b"daemon-off" => {
            if let Some(mut child) = state.daemon.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
            Ok(b"OK".to_vec())
        }
        // Bounded in-guest daemon diagnostics (issue #212): liveness plus the
        // tail of the daemon's captured stderr. Never more than one small
        // reply; the diagnostics philosophy of the php lane (bounded
        // host-visible reasons instead of dropped connections).
        b"daemon-peek" => {
            let status = match state.daemon.as_mut() {
                Some(child) => match child.try_wait() {
                    Ok(Some(status)) => format!(
                        "exited:{}",
                        status
                            .code()
                            .map(|code| code.to_string())
                            .unwrap_or_else(|| "signal".to_string())
                    ),
                    Ok(None) => "alive".to_string(),
                    Err(error) => format!("wait-error:{error}"),
                },
                None => "disarmed".to_string(),
            };
            let tail = std::fs::read("/scratch/daemon.err")
                .map(|bytes| {
                    let start = bytes.len().saturating_sub(96);
                    String::from_utf8_lossy(&bytes[start..]).into_owned()
                })
                .unwrap_or_default();
            let mut reply = format!("{status}|{tail}").into_bytes();
            reply.truncate(160);
            Ok(reply)
        }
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

#[cfg(test)]
mod scenario_control_tests {
    use super::{App, State, control};
    use std::sync::{Arc, Mutex};

    fn app() -> App {
        Arc::new(Mutex::new(State::default()))
    }

    #[test]
    fn tcp_bridge_accepts_loopback_ports_only() {
        let app = app();
        assert_eq!(control(&app, b"tcp-on 8080").unwrap(), b"OK");
        assert_eq!(
            control(&app, b"tcp-on 6379").unwrap(),
            b"OK",
            "redis lane target"
        );
        for bad in [
            &b"tcp-on 0"[..],
            b"tcp-on 99999",
            b"tcp-on 012a",
            b"tcp-on -1",
            b"tcp-on ",
        ] {
            assert!(
                control(&app, bad).is_err(),
                "port must be 1-65535: {:?}",
                bad
            );
        }
    }

    #[test]
    fn tcp_off_clears_the_bridge() {
        let app = app();
        control(&app, b"tcp-on 8080").unwrap();
        assert_eq!(control(&app, b"tcp-off").unwrap(), b"OK");
        assert!(app.lock().unwrap().tcp_port.is_empty());
    }

    #[test]
    fn daemon_paths_must_be_absolute_without_traversal() {
        let app = app();
        for bad in [
            &b"daemon-on relative/busybox"[..],
            b"daemon-on /bin/../etc/sh",
        ] {
            assert!(control(&app, bad).is_err(), "reject {:?}", bad);
        }
        // The error they leave behind must not leave a half-armed daemon.
        assert!(app.lock().unwrap().daemon.is_none());
    }

    #[test]
    fn daemon_on_accepts_at_most_one_daemon() {
        let app = app();
        control(&app, b"daemon-on /bin/true").unwrap();
        assert!(control(&app, b"daemon-on /bin/true").is_err());
        assert_eq!(control(&app, b"daemon-off").unwrap(), b"OK");
        assert!(app.lock().unwrap().daemon.is_none());
    }
}
