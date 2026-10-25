#![forbid(unsafe_code)]
//! Test driver only. All guest-facing enforcement lives in sovereign_transport.

#[cfg(target_os = "linux")]
fn main() -> std::io::Result<()> {
    use sovereign_transport::{Binding, Endpoint};
    use std::{
        io::{self, BufRead, Read, Write},
        path::Path,
    };
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 5 {
        return Err(io::Error::other("expected socket principal cid pid uid"));
    }
    let number = |index: usize| args[index].parse::<u32>().map_err(io::Error::other);
    let binding = Binding::for_process(args[1].clone(), number(2)?, number(3)?, number(4)?)?;
    let mut endpoint = Endpoint::bind(Path::new(&args[0]), binding)?;
    println!(
        "{}",
        serde_json::json!({"ready":true, "generation":endpoint.generation()})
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
