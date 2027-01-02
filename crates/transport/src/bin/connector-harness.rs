#![forbid(unsafe_code)]
//! Test driver only (issues #358, #359): the restricted connector behind the guest
//! transport, dialing one explicit loopback sink.

#[cfg(target_os = "linux")]
fn main() -> std::io::Result<()> {
    use sovereign_transport::{Binding, Endpoint, connector_fixture::ConnectorFixture};
    use std::{
        io::{self, BufRead, Read, Write},
        path::Path,
    };
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 6 && args.len() != 8 {
        return Err(io::Error::other(
            "expected socket principal cid pid uid loopback-sink [alert-feed max-bytes]",
        ));
    }
    let number = |index: usize| args[index].parse::<u32>().map_err(io::Error::other);
    let binding = Binding::for_process(args[1].clone(), number(2)?, number(3)?, number(4)?)?;
    let mut fixture =
        ConnectorFixture::accept_local(&args[1], args[5].parse().map_err(io::Error::other)?)?;
    if let [feed, max_bytes] = &args[6..] {
        fixture =
            fixture.with_alert_feed(feed.into(), max_bytes.parse().map_err(io::Error::other)?);
    }
    let audit = fixture.audit();
    let mut endpoint = Endpoint::bind_connector(Path::new(&args[0]), binding, fixture)?;
    println!(
        "{}",
        serde_json::json!({"ready":true, "driver_pid":std::process::id(), "generation":endpoint.generation()})
    );
    io::stdout().flush()?;
    let mut input = io::stdin().lock();
    loop {
        let mut command = String::new();
        let size = input.by_ref().take(32).read_line(&mut command)?;
        match command.as_str() {
            "stats\n" => println!("{}", serde_json::to_string(&endpoint.stats()?)?),
            "audit\n" => println!("{}", serde_json::to_string(&audit.snapshot())?),
            "close\n" | "" if size == 0 || command == "close\n" => {
                println!("{}", serde_json::to_string(&endpoint.close()?)?);
                io::stdout().flush()?;
                return Ok(());
            }
            _ => return Err(io::Error::other("invalid harness command")),
        }
        io::stdout().flush()?;
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::io::Result<()> {
    Err(std::io::Error::other("host transport requires Linux"))
}
