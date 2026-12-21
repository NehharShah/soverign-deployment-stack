//! Length-prefixed records with a single deadline covering header and body.

use std::{
    io::{self, Read, Write},
    time::{Duration, Instant},
};

/// Concrete socket implementations share whole-frame deadlines.
pub trait TimedIo: Read + Write {
    fn read_timeout(&self, timeout: Duration) -> io::Result<()>;
    fn write_timeout(&self, timeout: Duration) -> io::Result<()>;
}

impl TimedIo for std::net::TcpStream {
    fn read_timeout(&self, timeout: Duration) -> io::Result<()> {
        self.set_read_timeout(Some(timeout))
    }
    fn write_timeout(&self, timeout: Duration) -> io::Result<()> {
        self.set_write_timeout(Some(timeout))
    }
}

#[cfg(unix)]
impl TimedIo for std::os::unix::net::UnixStream {
    fn read_timeout(&self, timeout: Duration) -> io::Result<()> {
        self.set_read_timeout(Some(timeout))
    }
    fn write_timeout(&self, timeout: Duration) -> io::Result<()> {
        self.set_write_timeout(Some(timeout))
    }
}

#[cfg(target_os = "linux")]
impl TimedIo for vsock::VsockStream {
    fn read_timeout(&self, timeout: Duration) -> io::Result<()> {
        self.set_read_timeout(Some(timeout))
    }
    fn write_timeout(&self, timeout: Duration) -> io::Result<()> {
        self.set_write_timeout(Some(timeout))
    }
}

/// Maximum encoded request or response length, before allocating a body.
pub const MAX_FRAME: usize = 1024;
/// Maximum time spent reading or writing one entire frame.
pub const TIMEOUT: Duration = Duration::from_secs(1);

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "frame deadline expired"))
}

fn read_exact(
    stream: &mut impl TimedIo,
    mut buffer: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    while !buffer.is_empty() {
        stream.read_timeout(remaining(deadline)?)?;
        match stream.read(buffer) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(size) => buffer = &mut buffer[size..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Read a nonempty bounded record, including its four-byte big-endian length.
pub fn receive(stream: &mut impl TimedIo, timeout: Duration) -> io::Result<Vec<u8>> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid deadline"))?;
    let mut header = [0; 4];
    read_exact(stream, &mut header, deadline)?;
    let size = u32::from_be_bytes(header) as usize;
    if !(1..=MAX_FRAME).contains(&size) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid frame length",
        ));
    }
    let mut data = vec![0; size];
    read_exact(stream, &mut data, deadline)?;
    Ok(data)
}

/// Write a bounded record without resetting its deadline for partial writes.
pub fn send(stream: &mut impl TimedIo, data: &[u8]) -> io::Result<()> {
    if !(1..=MAX_FRAME).contains(&data.len()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid frame length",
        ));
    }
    let deadline = Instant::now() + TIMEOUT;
    let mut encoded = Vec::with_capacity(data.len() + 4);
    encoded.extend_from_slice(&(data.len() as u32).to_be_bytes());
    encoded.extend_from_slice(data);
    let mut pending = encoded.as_slice();
    while !pending.is_empty() {
        stream.write_timeout(remaining(deadline)?)?;
        match stream.write(pending) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(size) => pending = &pending[size..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}
