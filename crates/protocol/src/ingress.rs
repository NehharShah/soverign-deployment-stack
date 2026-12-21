//! Dedicated application records; not HTTP passthrough or socket routing commands.
use serde::{Deserialize, Serialize};
use std::io;

pub const APP_PORT: u32 = 8000;
pub const MAX_BODY: usize = 128;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppRequest {
    pub version: u8,
    pub body: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppReply {
    pub version: u8,
    pub body: String,
}

fn valid(version: u8, body: &str) -> io::Result<()> {
    if version != 1 || body.len() > MAX_BODY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid app record",
        ));
    }
    Ok(())
}
impl AppRequest {
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        valid(self.version, &self.body)?;
        Ok(serde_json::to_vec(self)?)
    }
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() > super::frame::MAX_FRAME {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let record: Self = serde_json::from_slice(bytes)?;
        valid(record.version, &record.body)?;
        Ok(record)
    }
}
impl AppReply {
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        valid(self.version, &self.body)?;
        Ok(serde_json::to_vec(self)?)
    }
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() > super::frame::MAX_FRAME {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let record: Self = serde_json::from_slice(bytes)?;
        valid(record.version, &record.body)?;
        Ok(record)
    }
}
