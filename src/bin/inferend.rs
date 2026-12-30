#![forbid(unsafe_code)]
//! inferend — the HTTP-triggered inference service binary (issue #365).
//!
//! A lightweight, LOCALHOST-ONLY service that launches the stack's jailed
//! Firecracker microVM, runs one prompt under a per-request policy with a
//! custom egress-policy declaration, and streams the sandboxed output back
//! as an NDJSON chunked stream. It never claims a hardware limb that did
//! not happen: the launch helper refuses honestly when the prerequisites
//! are absent.
//!
//! Honest discipline:
//! - **No user input is ever echoed** in a refusal, a log line or a reply.
//! - **Localhost only.** Binding to a non-loopback address refuses at startup.
//! - **Single-flight.** One request is handled at a time; this is a lightweight
//!   single-node component, not a multi-tenant service.
//! - **Bounded.** Request reads, per-line events, total relayed bytes and the
//!   overall wall clock are all bounded; the child is killed when the
//!   watchdog passes.
//! - **The egress policy is validated and recorded, never claimed.** The
//!   launch remains networkless (no network devices); the allowlist is a
//!   declaration of what a live launch would constrain a guest to. The live
//!   model-access limb is out of scope for this change.

use std::env;
use std::fs;
use std::io::{BufRead, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sovereign::inference;

const DEFAULT_LISTEN: &str = "127.0.0.1:9474";
const PRELAUNCH_TIMEOUT: Duration = Duration::from_secs(75);
const WATCHDOG_GRACE: Duration = Duration::from_secs(45);

struct Args {
    listen: String,
}

fn parse_args() -> Result<Args, &'static str> {
    let mut listen = DEFAULT_LISTEN.to_owned();
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--listen" => {
                let Some(value) = args.next() else {
                    return Err("--listen expects a value");
                };
                listen = value;
            }
            "--help" | "-h" => return Err("--help"),
            _ => return Err("unsupported argument; --help for usage"),
        }
    }
    Ok(Args { listen })
}

fn temp_dir() -> Result<PathBuf, String> {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let base = env::temp_dir();
    let dir = base.join(format!("inferend-{}-{}", std::process::id(), unique));
    fs::create_dir(&dir).map_err(|_| "cannot create per-run work directory".to_owned())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    Ok(dir)
}

fn remove_dir(dir: &Path) {
    let _ = fs::remove_dir_all(dir);
}

fn stream_line(stream: &mut TcpStream, line: &str) -> std::io::Result<()> {
    stream.write_all(&inference::chunked_event(line))?;
    stream.flush()
}

fn write_refusal(
    stream: &mut TcpStream,
    status: u16,
    reason: &'static str,
    class: &str,
    message: &str,
) -> std::io::Result<()> {
    let body = inference::refusal_response(status, reason, class, message);
    stream.write_all(&body)
}

fn reason_for(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        411 => "Length Required",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        422 => "Unprocessable Content",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    }
}

/// A read refusal from the transport layer: status, class, message.
type ReadRefusal = (u16, &'static str, &'static str);

/// Read the request head (bounded), then the body part already read.
fn read_request(stream: &mut TcpStream) -> Result<(Vec<u8>, Vec<u8>), ReadRefusal> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    let head_end;
    loop {
        if let Some(index) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            head_end = index + 4;
            break;
        }
        if buffer.len() > inference::HEAD_CEILING as usize {
            return Err((
                431,
                "head_too_large",
                "request head exceeds the maximum accepted size",
            ));
        }
        let read = stream
            .read(&mut chunk)
            .map_err(|_| (400, "read_error", "cannot read request"))?;
        if read == 0 {
            return Err((
                400,
                "connection_closed",
                "connection closed before the request was complete",
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.len() > inference::HEAD_CEILING as usize {
            return Err((
                431,
                "head_too_large",
                "request head exceeds the maximum accepted size",
            ));
        }
    }
    let head = buffer[..head_end].to_vec();
    let body = buffer.split_off(head_end);
    Ok((head, body))
}

fn read_body(stream: &mut TcpStream, body: &mut Vec<u8>, needed: usize) -> Result<(), ()> {
    let mut chunk = [0u8; 2048];
    while body.len() < needed {
        let read = stream.read(&mut chunk).map_err(|_| ())?;
        if read == 0 {
            return Err(());
        }
        body.extend_from_slice(&chunk[..read]);
    }
    Ok(())
}

/// Run the launch helper as a subprocess and relay its NDJSON stream.
fn run_launch(
    request: &inference::Request,
    repo_root: &Path,
    stream: &mut TcpStream,
) -> std::io::Result<()> {
    let helper = repo_root.join("scripts/kvm/sandbox_launch.py");
    if !helper.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "launch helper is missing",
        ));
    }
    let work = temp_dir().map_err(std::io::Error::other)?;
    let prompt_path = work.join("prompt.sh");
    let policy_path = work.join("policy.json");
    let prompt_bytes = request.prompt.as_bytes();
    fs::write(&prompt_path, prompt_bytes).map_err(std::io::Error::other)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&prompt_path, fs::Permissions::from_mode(0o600));
    }
    // The engine's resource envelope uses the shared lane's key names:
    // the prompt occupies the payload slot, and the output cap is the
    // console cap. The egress allowlist is carried for the launch-time
    // validation and the per-run audit record; the launch itself
    // remains networkless.
    let policy_json = serde_json::json!({
        "max_snippet_bytes": request.policy.max_prompt_bytes,
        "max_seconds": request.policy.max_seconds,
        "max_console_bytes": request.policy.max_output_bytes,
        "egress_hosts": request.policy.egress_hosts,
    });
    fs::write(&policy_path, policy_json.to_string()).map_err(std::io::Error::other)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o600));
    }

    let opt_in = env::var("SOVEREIGN_KVM_TEST_HOST").unwrap_or_default();
    let mut command = Command::new("python3");
    command
        .arg("scripts/kvm/sandbox_launch.py")
        .arg("--snippet")
        .arg(&prompt_path)
        .arg("--policy")
        .arg(&policy_path)
        .arg("--work")
        .arg(&work)
        .current_dir(repo_root)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env_remove("SOVEREIGN_KVM_TEST_HOST");
    if opt_in == "1" {
        command.env("SOVEREIGN_KVM_TEST_HOST", "1");
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }

    let mut child = command
        .stdout(Stdio::piped())
        .spawn()
        .map_err(std::io::Error::other)?;
    let stdout = child.stdout.take().expect("child piped stdout");
    let (tx, rx) = mpsc::channel::<Option<String>>();
    thread::spawn(move || {
        let mut reader = std::io::BufReader::new(stdout);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    if line.len() > 64 * 1024 {
                        // Oversized line from the helper: fail the stream honestly.
                        let _ = tx.send(Some("[line-overflow]".to_owned()));
                        break;
                    }
                    let _ = tx.send(Some(line.trim_end_matches(['\r', '\n']).to_owned()));
                }
                Err(_) => break,
            }
        }
        let _ = tx.send(None);
    });

    // Read the acceptance line (bounded).
    let first_line = rx.recv_timeout(PRELAUNCH_TIMEOUT);
    let (accepted, first_line) = match first_line {
        Ok(Some(line)) => {
            let accepted = line.contains(r#""type":"accepted""#);
            (accepted, line)
        }
        Ok(None) => (false, String::new()),
        Err(_) => (false, String::new()),
    };
    if !accepted {
        // Either the helper crashed or refused (hardware, prerequisites).
        let _ = child.kill();
        let _ = child.wait();
        remove_dir(&work);
        let class = if first_line.contains(r#""type":"refused""#) {
            "hardware-prerequisites"
        } else {
            "launch-failed"
        };
        let message = if first_line.contains(r#""type":"refused""#) {
            // Relay the helper's refusal message verbatim — it is a fixed,
            // static string produced by the helper.
            parse_refusal_message(&first_line)
                .unwrap_or("launch refused")
                .to_owned()
        } else {
            "launch helper did not accept the request".to_owned()
        };
        let body = inference::refusal_body(class, &message);
        let head = format!(
            "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes())?;
        stream.write_all(&body)?;
        return Ok(());
    }

    // Write the 200 head and relay the rest of the stream.
    stream.write_all(&inference::stream_response_head())?;
    stream.write_all(&inference::chunked_event(&first_line))?;
    stream.flush()?;

    let deadline =
        Instant::now() + Duration::from_secs(request.policy.max_seconds + WATCHDOG_GRACE.as_secs());
    let mut total_bytes: u64 = 0;
    let cap = request.policy.max_output_bytes + 32 * 1024; // slack for the accepted line etc.
    loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stream.write_all(&inference::chunked_event(
                r#"{"type":"error","class":"deadline","message":"wall deadline exceeded"}"#,
            ));
            let _ = stream.write_all(&inference::chunked_terminator());
            let _ = stream.flush();
            remove_dir(&work);
            return Ok(());
        };
        let timeout = remaining.min(Duration::from_millis(100));
        let line = rx.recv_timeout(timeout);
        match line {
            Ok(Some(line)) => {
                let is_overflow = line == "[line-overflow]";
                if is_overflow {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stream.write_all(&inference::chunked_event(
                        r#"{"type":"error","class":"line_overflow","message":"event too large"}"#,
                    ));
                    let _ = stream.write_all(&inference::chunked_terminator());
                    let _ = stream.flush();
                    remove_dir(&work);
                    return Ok(());
                }
                total_bytes += line.len() as u64;
                if total_bytes > cap {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stream.write_all(&inference::chunked_event(
                        r#"{"type":"error","class":"output_cap","message":"output cap exceeded"}"#,
                    ));
                    let _ = stream.write_all(&inference::chunked_terminator());
                    let _ = stream.flush();
                    remove_dir(&work);
                    return Ok(());
                }
                let _ = stream_line(stream, &line);
            }
            Ok(None) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    let _ = stream.write_all(&inference::chunked_terminator());
    let _ = stream.flush();
    let _ = child.wait();
    remove_dir(&work);
    Ok(())
}

fn parse_refusal_message(first_line: &str) -> Option<&str> {
    // The helper's refusal message is a static string the helper owns;
    // extract it defensively with a fixed-pattern scan, never from user input.
    let key = r#""message":""#;
    let start = first_line.find(key)? + key.len();
    let rest = &first_line[start..];
    let end = rest.find('"')?;
    Some(&rest[..end]).filter(|m| !m.is_empty())
}

fn handle_connection(mut stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_nodelay(true);

    let (head, mut body) = match read_request(&mut stream) {
        Ok(parts) => parts,
        Err((status, class, message)) => {
            let _ = write_refusal(&mut stream, status, reason_for(status), class, message);
            return;
        }
    };

    let head = match inference::parse_head(&head) {
        Ok(head) => head,
        Err(refusal) => {
            let reason = reason_for(refusal.status);
            let _ = write_refusal(
                &mut stream,
                refusal.status,
                reason,
                refusal.class,
                refusal.message,
            );
            return;
        }
    };

    if head.expect_continue {
        let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        let _ = stream.flush();
    }

    let needed = head.content_length as usize;
    if let Err(()) = read_body(&mut stream, &mut body, needed) {
        let _ = write_refusal(
            &mut stream,
            400,
            "Bad Request",
            "read_error",
            "cannot read request body",
        );
        return;
    }
    if body.len() < needed {
        let _ = write_refusal(
            &mut stream,
            400,
            "Bad Request",
            "read_error",
            "cannot read request body",
        );
        return;
    }
    body.truncate(needed);

    let request = match inference::parse_request(&body) {
        Ok(request) => request,
        Err(refusal) => {
            let _ = write_refusal(
                &mut stream,
                refusal.status(),
                reason_for(refusal.status()),
                refusal.class(),
                refusal.message(),
            );
            return;
        }
    };
    if let Err(refusal) = inference::evaluate_request(&request) {
        let _ = write_refusal(
            &mut stream,
            refusal.status(),
            reason_for(refusal.status()),
            refusal.class(),
            refusal.message(),
        );
        return;
    }

    let repo_root = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let _ = run_launch(&request, &repo_root, &mut stream);
}

fn main() -> std::process::ExitCode {
    let args = match parse_args() {
        Ok(args) => args,
        Err("--help") => {
            eprintln!("usage: inferend [--listen host:port]");
            return std::process::ExitCode::SUCCESS;
        }
        Err(message) => {
            eprintln!("inferend: {message}");
            return std::process::ExitCode::from(2);
        }
    };
    let (host, port) = match inference::parse_listen_addr(&args.listen) {
        Ok(parts) => parts,
        Err(message) => {
            eprintln!("inferend: {message}");
            return std::process::ExitCode::from(2);
        }
    };
    let listener = match TcpListener::bind((host.as_str(), port)) {
        Ok(listener) => listener,
        Err(_) => {
            eprintln!(
                "inferend: cannot bind {}:{}",
                args.listen.split(':').next().unwrap_or("?"),
                port
            );
            return std::process::ExitCode::from(2);
        }
    };
    eprintln!(
        "inferend listening on {}:{} (localhost only, single-flight); not a public service",
        host, port
    );
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => handle_connection(stream),
            Err(_) => continue,
        }
    }
    std::process::ExitCode::SUCCESS
}
