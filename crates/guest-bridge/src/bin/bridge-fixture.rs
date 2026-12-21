#![forbid(unsafe_code)]
//! Test-only PID1/control server and malicious bridge replacement. Never an app loader.

#[cfg(target_os = "linux")]
#[path = "bridge-fixture/app.rs"]
mod app;

#[cfg(target_os = "linux")]
mod fixture {
    use nix::{
        mount::{MsFlags, mount},
        sys::{
            socket::{self, AddressFamily, SockFlag, SockType, VsockAddr, sockopt},
            time::TimeVal,
        },
    };
    use sovereign_protocol::{decode_request, frame};
    use std::{
        fs,
        io::{self, Read, Write},
        net::Shutdown,
        os::fd::AsRawFd,
        process::Command,
        time::Duration,
    };
    use vsock::{VsockListener, VsockStream};

    fn raw(payload: &[u8], truncate: bool) -> io::Result<Vec<u8>> {
        let fd = socket::socket(
            AddressFamily::Vsock,
            SockType::Stream,
            SockFlag::SOCK_CLOEXEC,
            None,
        )?;
        socket::setsockopt(&fd, sockopt::SendTimeout, &TimeVal::new(1, 0))?;
        socket::connect(fd.as_raw_fd(), &VsockAddr::new(2, 7001))?;
        let mut stream = VsockStream::from(fd);
        stream.set_write_timeout(Some(Duration::from_secs(1)))?;
        stream.write_all(payload)?;
        if truncate {
            stream.shutdown(Shutdown::Write)?;
        }
        frame::receive(&mut stream, Duration::from_secs(2))
    }

    /// Hostile-guest helper for issue #18: attempt one raw vsock connection to an
    /// arbitrary CID and port and print the outcome (`connected`, `timeout` or
    /// `errno:<n>`). It sends no data. The wait is bounded to 500 ms because the
    /// whole app request, including this helper, must answer well inside the
    /// ingress's one-second frame deadline.
    fn vsock_connect(cid: &str, port: &str) -> io::Result<()> {
        use nix::{
            errno::Errno,
            poll::{PollFd, PollFlags, PollTimeout, poll},
        };
        use std::os::fd::AsFd;
        let address = VsockAddr::new(
            cid.parse().map_err(io::Error::other)?,
            port.parse().map_err(io::Error::other)?,
        );
        let fd = socket::socket(
            AddressFamily::Vsock,
            SockType::Stream,
            SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
            None,
        )?;
        let outcome = match socket::connect(fd.as_raw_fd(), &address) {
            Ok(()) => "connected".to_owned(),
            Err(Errno::EINPROGRESS) => {
                let mut descriptors = [PollFd::new(fd.as_fd(), PollFlags::POLLOUT)];
                match poll(&mut descriptors, PollTimeout::from(500_u16)) {
                    Ok(0) => "timeout".to_owned(),
                    Ok(_) => match socket::getsockopt(&fd, sockopt::SocketError)? {
                        0 => "connected".to_owned(),
                        error => format!("errno:{error}"),
                    },
                    Err(error) => format!("errno:{}", error as i32),
                }
            }
            Err(error) => format!("errno:{}", error as i32),
        };
        println!("{outcome}");
        Ok(())
    }

    fn replacement() -> io::Result<()> {
        let args: Vec<_> = std::env::args().skip(1).collect();
        if args.len() == 3 && args[0] == "vsock-connect" {
            return vsock_connect(&args[1], &args[2]);
        }
        if args.len() != 3 {
            return Err(io::Error::other("replacement expects three args"));
        }
        // Deliberately ignore the bridge's request validation. The third argument
        // is a hostile raw JSON claim, framed independently of the bridge library.
        let bytes = args[2].as_bytes();
        if bytes.len() > 1024 {
            return Err(io::Error::other("fixture bound"));
        }
        let mut wire = (bytes.len() as u32).to_be_bytes().to_vec();
        wire.extend_from_slice(bytes);
        let response = raw(&wire, false)?;
        io::stdout().write_all(&response)?;
        Ok(())
    }

    fn init() -> io::Result<()> {
        let restricted = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
        mount(
            Some("proc"),
            "/proc",
            Some("proc"),
            restricted,
            None::<&str>,
        )?;
        mount(
            Some("sysfs"),
            "/sys",
            Some("sysfs"),
            restricted | MsFlags::MS_RDONLY,
            None::<&str>,
        )?;
        // Disk-root kernel has already mounted devtmpfs.
        mount(
            None::<&str>,
            "/dev",
            None::<&str>,
            MsFlags::MS_REMOUNT | MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
            None::<&str>,
        )?;
        mount(
            Some("tmpfs"),
            "/scratch",
            Some("tmpfs"),
            restricted,
            // mode=0777 (issue #212): the scenario service daemons run under a
            // non-root User, and the P2 RCE oracle needs an unprivileged child
            // to be able to write the host-visible sentinel here. The tmpfs
            // keeps nosuid/nodev/noexec, and the whole guest is untrusted lab
            // territory — the readability change makes the plaintext oracle
            // reachable, not the boundary weaker.
            Some("size=8388608,mode=0777"),
        )?;
        // Bring loopback up: the kernel only registers the lo device, it never
        // assigns 127.0.0.1 — the scenario guest has no ifup/netbase, and the
        // issue-212 tcp bridge dials 127.0.0.1 in-guest (ENETUNREACH otherwise,
        // observed run 50011417002 even with the probe init fixed: scenario
        // images run THIS binary as init, not guest-image-probe).
        std::process::Command::new("/bin/busybox")
            .args(["ifconfig", "lo", "127.0.0.1", "up"])
            .status()
            .and_then(|status| {
                if status.success() {
                    Ok(())
                } else {
                    Err(io::Error::other("loopback bring-up failed"))
                }
            })?;
        println!("SOVEREIGN_010_INVENTORY_BEGIN");
        for (kind, directory) in [("net", "/sys/class/net"), ("block", "/sys/class/block")] {
            let mut entries: Vec<_> = fs::read_dir(directory)?
                .map(|e| e.map(|e| e.file_name()))
                .collect::<io::Result<_>>()?;
            entries.sort();
            for entry in entries {
                println!("{kind}:{}", entry.to_string_lossy());
            }
        }
        for entry in fs::read_dir("/sys/bus/virtio/devices")? {
            println!(
                "virtio:{}",
                fs::read_to_string(entry?.path().join("device"))?.trim()
            );
        }
        println!("SOVEREIGN_010_READY");
        Ok(())
    }

    fn number(stream: &mut impl Read) -> io::Result<u32> {
        let mut bytes = [0; 4];
        stream.read_exact(&mut bytes)?;
        Ok(u32::from_be_bytes(bytes))
    }

    fn control(mut stream: VsockStream, app: &super::app::App) -> io::Result<()> {
        stream.set_read_timeout(Some(Duration::from_secs(15)))?;
        stream.set_write_timeout(Some(Duration::from_secs(3)))?;
        loop {
            let mut opcode = [0];
            stream.read_exact(&mut opcode)?;
            let _cid = number(&mut stream)?;
            let _port = number(&mut stream)?;
            let _source = number(&mut stream)?;
            let size = number(&mut stream)? as usize;
            if size > 2048 {
                return Err(io::Error::other("control too large"));
            }
            let mut bytes = vec![0; size];
            stream.read_exact(&mut bytes)?;
            let response = (|| -> io::Result<Vec<u8>> {
                match opcode[0] {
                    7 => super::app::control(app, &bytes),
                    1 | 6 => raw(&bytes, opcode[0] == 6),
                    4 => {
                        let request = decode_request(&bytes)?;
                        let mut child = Command::new("/bin/guest-bridge")
                            .args([request.principal, request.cid.to_string(), request.message])
                            .stdout(std::process::Stdio::piped())
                            .stderr(std::process::Stdio::null())
                            .spawn()?;
                        println!("SOVEREIGN_013_CHILD {}", child.id());
                        // A hard fixture deadline also bounds the deliberately replaced process.
                        let deadline = std::time::Instant::now() + Duration::from_secs(4);
                        loop {
                            if let Some(status) = child.try_wait()? {
                                let mut output = Vec::new();
                                child
                                    .stdout
                                    .take()
                                    .ok_or_else(|| io::Error::other("missing output"))?
                                    .take(1025)
                                    .read_to_end(&mut output)?;
                                if !status.success() || output.len() > 1024 {
                                    return Err(io::Error::other(
                                        "bridge failed or oversized output",
                                    ));
                                }
                                if output.ends_with(b"\n") {
                                    output.pop();
                                }
                                return Ok(output);
                            }
                            if std::time::Instant::now() >= deadline {
                                child.kill()?;
                                child.wait()?;
                                return Err(io::ErrorKind::TimedOut.into());
                            }
                            std::thread::sleep(Duration::from_millis(5));
                        }
                    }
                    5 => {
                        mount(
                            Some("/init"),
                            "/bin/guest-bridge",
                            None::<&str>,
                            MsFlags::MS_BIND,
                            None::<&str>,
                        )?;
                        Ok(b"REPLACED".to_vec())
                    }
                    _ => Err(io::Error::other("unsupported control operation")),
                }
            })();
            let (status, bytes) = match response {
                Ok(bytes) => (0u8, bytes),
                Err(_) => (1u8, vec![]),
            };
            stream.write_all(&[status])?;
            stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
            stream.write_all(&bytes)?;
        }
    }

    pub fn run() -> io::Result<()> {
        if std::process::id() != 1 {
            return replacement();
        }
        init()?;
        let app = super::app::start()?;
        let listener = VsockListener::bind_with_cid_port(u32::MAX, 7000)?;
        println!("SOVEREIGN_011_READY");
        for stream in listener.incoming() {
            let _ = control(stream?, &app);
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn main() -> std::io::Result<()> {
    fixture::run()
}
#[cfg(not(target_os = "linux"))]
fn main() -> std::io::Result<()> {
    Err(std::io::Error::other("fixture requires Linux"))
}
