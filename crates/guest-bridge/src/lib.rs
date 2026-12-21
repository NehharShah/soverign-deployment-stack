#![forbid(unsafe_code)]
//! Untrusted compatibility plumbing. Replacing this client cannot grant authority.
//! One connection per exchange, no retries and no alternative network path.

use sovereign_protocol::{Reply, Request, decode_reply, encode_request, frame};
use std::io;

/// Exchange with an already connected socket; errors discard the caller-owned
/// connection. Each complete request/response has a one-second I/O deadline.
pub fn exchange_connected(mut stream: impl frame::TimedIo, request: &Request) -> io::Result<Reply> {
    let bytes = encode_request(request)?;
    frame::send(&mut stream, &bytes)?;
    let reply = decode_reply(&frame::receive(&mut stream, frame::TIMEOUT)?)?;
    if reply.instance != request.principal || reply.message != request.message {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reply does not match request",
        ));
    }
    Ok(reply)
}

/// Fixed host endpoint for the current echo experiment. It is not a general
/// socket forwarder. Guest-side destination limits are not a security boundary.
#[cfg(target_os = "linux")]
pub fn exchange(request: &Request) -> io::Result<Reply> {
    use nix::{
        errno::Errno,
        poll::{PollFd, PollFlags, PollTimeout, poll},
        sys::socket::{self, AddressFamily, SockFlag, SockType, VsockAddr, sockopt},
    };
    use std::{
        os::fd::{AsFd, AsRawFd},
        time::Instant,
    };
    // Validate before creating any connection; no fallback on any failure.
    encode_request(request)?;
    let deadline = Instant::now() + frame::TIMEOUT;
    let fd = socket::socket(
        AddressFamily::Vsock,
        SockType::Stream,
        SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
        None,
    )?;
    match socket::connect(fd.as_raw_fd(), &VsockAddr::new(2, 7001)) {
        Ok(()) => {}
        Err(Errno::EINPROGRESS) => loop {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))?;
            let mut descriptors = [PollFd::new(fd.as_fd(), PollFlags::POLLOUT)];
            let timeout = PollTimeout::try_from(remaining).map_err(io::Error::other)?;
            match poll(&mut descriptors, timeout) {
                Ok(0) => continue,
                Ok(_) => {
                    let error = socket::getsockopt(&fd, sockopt::SocketError)?;
                    if error != 0 {
                        return Err(io::Error::from_raw_os_error(error));
                    }
                    socket::getpeername::<VsockAddr>(fd.as_raw_fd())?;
                    break;
                }
                Err(Errno::EINTR) => continue,
                Err(error) => return Err(error.into()),
            }
        },
        Err(error) => return Err(error.into()),
    }
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let stream = vsock::VsockStream::from(fd);
    stream.set_nonblocking(false)?;
    exchange_connected(stream, request)
}
