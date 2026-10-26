#![forbid(unsafe_code)]
//! Host-controlled experiment driver; never accepts configuration from HTTP.
#[cfg(target_os = "linux")]
fn main() -> std::io::Result<()> {
    use sovereign_transport::{Binding, ingress::Ingress};
    use std::{
        io::{self, BufRead, Read, Write},
        path::Path,
    };
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 6 {
        return Err(io::Error::other(
            "expected vmm-socket principal cid pid uid host",
        ));
    }
    let number = |i: usize| args[i].parse::<u32>().map_err(io::Error::other);
    let binding = Binding::for_process(args[1].clone(), number(2)?, number(3)?, number(4)?)?;
    let mut ingress = Ingress::bind(Path::new(&args[0]), binding, &args[5])?;
    println!(
        "{}",
        serde_json::json!({"ready":true,"address":ingress.address().to_string(),"generation":ingress.generation()})
    );
    io::stdout().flush()?;
    let mut input = io::stdin().lock();
    loop {
        let mut command = String::new();
        let size = input.by_ref().take(32).read_line(&mut command)?;
        match command.as_str() {
            "stats\n" => println!("{}", serde_json::to_string(&ingress.stats()?)?),
            "close\n" | "" if size == 0 || command == "close\n" => {
                println!("{}", serde_json::to_string(&ingress.close()?)?);
                io::stdout().flush()?;
                return Ok(());
            }
            _ => return Err(io::Error::other("invalid ingress driver command")),
        }
        io::stdout().flush()?;
    }
}
#[cfg(not(target_os = "linux"))]
fn main() -> std::io::Result<()> {
    Err(std::io::Error::other("ingress requires Linux"))
}
