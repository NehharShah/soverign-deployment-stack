//! Untrusted guest app and deliberate hostile response modes, for experiments only.
use sovereign_protocol::{
    frame,
    ingress::{APP_PORT, AppReply, AppRequest},
};
use std::{
    io::{self, Write},
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};
use vsock::VsockListener;

#[derive(Default)]
pub struct State {
    mode: String,
    connections: u64,
    requests: u64,
    last: String,
}
pub type App = Arc<Mutex<State>>;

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
                    let request =
                        AppRequest::decode(&frame::receive(&mut stream, frame::TIMEOUT)?)?;
                    let mode = {
                        let mut state = shared.lock().map_err(|_| io::Error::other("poison"))?;
                        state.requests += 1;
                        state.last = request.body.clone();
                        state.mode.clone()
                    };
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
        b"echo" | b"oversize" | b"invalid" | b"version" | b"headers" | b"timeout" => {
            state.mode = std::str::from_utf8(bytes).map_err(io::Error::other)?.into();
            Ok(b"OK".to_vec())
        }
        _ => Err(io::Error::other("invalid app control")),
    }
}
