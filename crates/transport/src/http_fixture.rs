//! Fixed local HTTP record-and-echo connector, not a general HTTP proxy.
use crate::gateway::{Request, ResourceClaim};
use serde::Deserialize;
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream},
    time::{Duration, Instant},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HttpRequest {
    version: u8,
    generation: String,
    capability: String,
    operation: String,
    resource: ResourceClaim,
    payload: String,
    destination: String,
    method: String,
    path: String,
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid local HTTP fixture operation",
    )
}

pub(crate) fn decode(message: &str, destination: SocketAddr) -> io::Result<Request> {
    let request: HttpRequest = serde_json::from_str(message).map_err(|_| invalid())?;
    // Never resolve or normalize caller-supplied addresses, URLs, paths or methods.
    if request.destination != destination.to_string()
        || request.method != "POST"
        || request.path != "/records"
    {
        return Err(invalid());
    }
    Ok(Request {
        version: request.version,
        generation: request.generation,
        capability: request.capability,
        operation: request.operation,
        resource: request.resource,
        payload: request.payload,
    })
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

pub(crate) fn exchange(
    destination: SocketAddr,
    payload: &[u8],
    max_response: u64,
) -> io::Result<()> {
    let mut stream = TcpStream::connect_timeout(&destination, Duration::from_millis(250))?;
    let mut request = format!("POST /records HTTP/1.1\r\nHost: {destination}\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n",payload.len()).into_bytes();
    request.extend_from_slice(payload);
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut pending = request.as_slice();
    while !pending.is_empty() {
        stream.set_write_timeout(Some(remaining(deadline)?))?;
        let size = stream.write(pending)?;
        if size == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        pending = &pending[size..];
    }
    // One response deadline covers header and body, not a fresh timeout per byte.
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut bytes = Vec::with_capacity(1024);
    while !bytes.ends_with(b"\r\n\r\n") {
        if bytes.len() == 1024 {
            return Err(invalid());
        }
        stream.set_read_timeout(Some(remaining(deadline)?))?;
        let mut byte = [0];
        stream.read_exact(&mut byte)?;
        bytes.push(byte[0]);
    }
    if !bytes.starts_with(b"HTTP/1.1 200 OK\r\n") {
        return Err(invalid());
    }
    let mut headers = [httparse::EMPTY_HEADER; 4];
    let mut response = httparse::Response::new(&mut headers);
    if response.parse(&bytes).map_err(|_| invalid())? != httparse::Status::Complete(bytes.len())
        || response.code != Some(200)
        || response.version != Some(1)
    {
        return Err(invalid());
    }
    let mut length = None;
    let mut content_type = false;
    let mut connection = false;
    for header in response.headers {
        match header.name.to_ascii_lowercase().as_str() {
            "content-length" if length.is_none() => {
                let text = std::str::from_utf8(header.value).map_err(|_| invalid())?;
                if text.is_empty()
                    || !text.bytes().all(|b| b.is_ascii_digit())
                    || (text.len() > 1 && text.starts_with('0'))
                {
                    return Err(invalid());
                }
                let size: usize = text.parse().map_err(|_| invalid())?;
                if size as u64 > max_response || size != payload.len() {
                    return Err(invalid());
                }
                length = Some(size);
            }
            "content-type" if !content_type && header.value == b"application/octet-stream" => {
                content_type = true
            }
            "connection" if !connection && header.value == b"close" => connection = true,
            _ => return Err(invalid()),
        }
    }
    let mut body = vec![0; length.ok_or_else(invalid)?];
    let mut pending = body.as_mut_slice();
    while !pending.is_empty() {
        stream.set_read_timeout(Some(remaining(deadline)?))?;
        let size = stream.read(pending)?;
        if size == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        pending = &mut pending[size..];
    }
    if body != payload {
        return Err(invalid());
    }
    // This is a one-shot connector: trailing bytes cannot be reused as a response
    // or interpreted as a redirect/upgrade. Drop the connection without retrying.
    Ok(())
}
