#![forbid(unsafe_code)]
//! Untrusted test instrumentation. No authorization decisions occur in the guest.

use nix::sys::{
    socket::{self, AddressFamily, SockFlag, SockType, VsockAddr, sockopt},
    time::TimeVal,
};
use std::{
    io::{self, Read, Write},
    os::fd::AsRawFd,
    time::Duration,
};
use vsock::{VsockListener, VsockStream};

const CONTROL_PORT: u32 = 7000;
const MAX_CONTROL: usize = 2048;
const MAX_RESPONSE: usize = 1024;

fn number(stream: &mut impl Read) -> io::Result<u32> {
    let mut data = [0; 4];
    stream.read_exact(&mut data)?;
    Ok(u32::from_be_bytes(data))
}

fn connect(cid: u32, port: u32, source: Option<u32>) -> io::Result<VsockStream> {
    let fd = socket::socket(
        AddressFamily::Vsock,
        SockType::Stream,
        SockFlag::SOCK_CLOEXEC,
        None,
    )?;
    socket::setsockopt(&fd, sockopt::SendTimeout, &TimeVal::new(2, 0))?;
    socket::setsockopt(&fd, sockopt::ReceiveTimeout, &TimeVal::new(2, 0))?;
    if let Some(source) = source {
        socket::bind(fd.as_raw_fd(), &VsockAddr::new(source, u32::MAX))?;
    }
    socket::connect(fd.as_raw_fd(), &VsockAddr::new(cid, port))?;
    Ok(VsockStream::from(fd))
}

fn exchange(stream: &mut VsockStream, payload: &[u8]) -> io::Result<Vec<u8>> {
    stream.write_all(payload)?;
    let size = number(stream)? as usize;
    if size > MAX_RESPONSE {
        return Err(io::Error::other("oversized response"));
    }
    let mut data = vec![0; size];
    stream.read_exact(&mut data)?;
    Ok(data)
}

fn control(mut control: VsockStream) -> io::Result<()> {
    control.set_read_timeout(Some(Duration::from_secs(15)))?;
    control.set_write_timeout(Some(Duration::from_secs(3)))?;
    let mut connection: Option<VsockStream> = None;
    loop {
        let mut opcode = [0];
        control.read_exact(&mut opcode)?;
        let cid = number(&mut control)?;
        let port = number(&mut control)?;
        let source = number(&mut control)?;
        let size = number(&mut control)? as usize;
        if size > MAX_CONTROL {
            return Err(io::Error::other("oversized control request"));
        }
        let mut payload = vec![0; size];
        control.read_exact(&mut payload)?;
        let response = (|| {
            match opcode[0] {
                1 | 3 => {
                    connection = None;
                    connection = Some(connect(cid, port, (opcode[0] == 3).then_some(source))?);
                }
                2 => {}
                _ => return Err(io::Error::other("unknown control operation")),
            }
            exchange(
                connection
                    .as_mut()
                    .ok_or_else(|| io::Error::other("no open channel"))?,
                &payload,
            )
        })();
        match response {
            Ok(data) => {
                control.write_all(&[0])?;
                control.write_all(&(data.len() as u32).to_be_bytes())?;
                control.write_all(&data)?;
            }
            Err(_) => {
                connection = None;
                control.write_all(&[1, 0, 0, 0, 0])?;
            }
        }
    }
}

fn main() -> io::Result<()> {
    let listener = VsockListener::bind_with_cid_port(u32::MAX, CONTROL_PORT)?;
    println!("SOVEREIGN_011_READY");
    for stream in listener.incoming() {
        // One bounded control connection at a time, only for the trusted harness.
        let _ = control(stream?);
    }
    Ok(())
}
