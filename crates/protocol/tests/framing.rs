#![cfg(unix)]
#![forbid(unsafe_code)]
use sovereign_protocol::frame;
use std::{
    io::{self, Write},
    net::Shutdown,
    os::unix::net::UnixStream,
};

#[test]
fn eof_in_header_or_body_fails_without_a_partial_record() {
    for bytes in [b"".as_slice(), b"\0\0", b"\0\0\0\x14{"] {
        let (mut reader, mut writer) = UnixStream::pair().unwrap();
        writer.write_all(bytes).unwrap();
        writer.shutdown(Shutdown::Write).unwrap();
        assert_eq!(
            frame::receive(&mut reader, frame::TIMEOUT)
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
}
