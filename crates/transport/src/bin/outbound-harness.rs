#![forbid(unsafe_code)]
//! Test driver only. Explicit local HTTP fixture grants only; not production policy approval.

#[cfg(target_os = "linux")]
fn main() -> std::io::Result<()> {
    use sovereign::authority::{Capability, Constraint, Operation, Resource, Workload};
    use sovereign_transport::{Binding, Endpoint, gateway::FixturePolicy};
    use std::{
        io::{self, BufRead, Read, Write},
        path::Path,
    };
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 8 {
        return Err(io::Error::other(
            "expected socket principal cid pid uid loopback-sink artifact grant-or-deny",
        ));
    }
    let number = |index: usize| args[index].parse::<u32>().map_err(io::Error::other);
    let binding = Binding::for_process(args[1].clone(), number(2)?, number(3)?, number(4)?)?;
    let policy = match args[7].as_str() {
        "grant" => Some(FixturePolicy::accept_local_http_fixture(
            Capability::new(
                "record",
                Workload::new(&args[1]).map_err(io::Error::other)?,
                Operation::new("fixture.record").map_err(io::Error::other)?,
                Resource::new("fixture", "local", "records").map_err(io::Error::other)?,
                [
                    Constraint::max_request_bytes(64).map_err(io::Error::other)?,
                    Constraint::max_response_bytes(64).map_err(io::Error::other)?,
                ],
            )
            .map_err(io::Error::other)?,
            args[5].parse().map_err(io::Error::other)?,
            &args[6],
        )?),
        "deny" => None,
        _ => return Err(io::Error::other("unknown host acceptance mode")),
    };
    let policy_digest = policy.as_ref().map(|p| p.digest().to_owned());
    let artifact_digest = policy.as_ref().map(|p| p.artifact().to_owned());
    let mut endpoint = Endpoint::bind_gateway(Path::new(&args[0]), binding, policy)?;
    println!(
        "{}",
        serde_json::json!({"ready":true, "driver_pid":std::process::id(), "generation":endpoint.generation(), "policy_digest":policy_digest, "artifact_digest":artifact_digest})
    );
    io::stdout().flush()?;
    let mut input = io::stdin().lock();
    loop {
        let mut command = String::new();
        let size = input.by_ref().take(32).read_line(&mut command)?;
        match command.as_str() {
            "stats\n" => println!("{}", serde_json::to_string(&endpoint.stats()?)?),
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
