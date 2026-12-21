#![forbid(unsafe_code)]
//! Experimental echo transport, not a capability protocol or authorization grant.

pub mod frame;
pub mod ingress;

use serde::{Deserialize, Serialize};
use std::io;

pub const VERSION: u8 = 1;
pub const MAX_MESSAGE: usize = 512;

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid versioned transport record",
    )
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub version: u8,
    pub principal: String,
    pub cid: u32,
    pub message: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub version: u8,
    pub instance: String,
    pub generation: String,
    pub message: String,
}

fn principal_valid(value: &str) -> bool {
    !value.is_empty() && value.len() <= 64
}

impl Request {
    pub fn validate(&self) -> io::Result<()> {
        if self.version != VERSION
            || !principal_valid(&self.principal)
            || !(3..u32::MAX).contains(&self.cid)
            || self.message.len() > MAX_MESSAGE
        {
            return Err(invalid());
        }
        Ok(())
    }
}

impl Reply {
    pub fn validate(&self) -> io::Result<()> {
        if self.version != VERSION
            || !principal_valid(&self.instance)
            || self.message.len() > MAX_MESSAGE
            || self.generation.len() != 32
            || !self
                .generation
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(invalid());
        }
        Ok(())
    }
}

fn bounded(bytes: &[u8]) -> io::Result<()> {
    if !(1..=frame::MAX_FRAME).contains(&bytes.len()) {
        return Err(invalid());
    }
    Ok(())
}

pub fn encode_request(request: &Request) -> io::Result<Vec<u8>> {
    request.validate()?;
    let bytes = serde_json::to_vec(request)?;
    bounded(&bytes)?;
    Ok(bytes)
}

pub fn decode_request(bytes: &[u8]) -> io::Result<Request> {
    bounded(bytes)?;
    let request: Request = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    request.validate()?;
    Ok(request)
}

pub fn encode_reply(reply: &Reply) -> io::Result<Vec<u8>> {
    reply.validate()?;
    let bytes = serde_json::to_vec(reply)?;
    bounded(&bytes)?;
    Ok(bytes)
}

pub fn decode_reply(bytes: &[u8]) -> io::Result<Reply> {
    if bytes == b"DENIED" {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    bounded(bytes)?;
    let reply: Reply = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    reply.validate()?;
    Ok(reply)
}
