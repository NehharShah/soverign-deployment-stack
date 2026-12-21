#![forbid(unsafe_code)]
//! One request per process. Application data is guest-local, never host identity.

#[cfg(target_os = "linux")]
fn main() -> std::io::Result<()> {
    use sovereign_protocol::{Request, VERSION};
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 3 {
        return Err(std::io::Error::other("expected principal cid message"));
    }
    let request = Request {
        version: VERSION,
        principal: args[0].clone(),
        cid: args[1].parse().map_err(std::io::Error::other)?,
        message: args[2].clone(),
    };
    let reply = sovereign_guest_bridge::exchange(&request)?;
    println!("{}", serde_json::to_string(&reply)?);
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::io::Result<()> {
    Err(std::io::Error::other("guest bridge requires Linux vsock"))
}
