#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
fn main() -> std::io::Result<()> {
    use sovereign_guest_image::{Inputs, Tools, build, check_tree, stage};
    use std::{fs, io, path::Path};
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if ![5, 6, 9].contains(&args.len()) {
        return Err(io::Error::other(
            "expected build/check-tree tools busybox init destination [bridge [php vuln safe]]",
        ));
    }
    let mut inputs = Inputs::new(fs::read(&args[2])?, fs::read(&args[3])?)?;
    if args.len() >= 6 {
        inputs = inputs.with_bridge(fs::read(&args[5])?)?;
    }
    if args.len() == 9 {
        inputs = inputs.with_app(
            fs::read(&args[6])?,
            fs::read(&args[7])?,
            fs::read(&args[8])?,
        )?;
    }
    match args[0].to_str() {
        Some("build") => println!(
            "{}",
            build(
                Path::new(&args[4]),
                &Tools::new(Path::new(&args[1]))?,
                &inputs
            )?
        ),
        Some("check-tree") => check_tree(Path::new(&args[4]), &inputs)?,
        Some("stage") => stage(Path::new(&args[4]), &inputs)?,
        _ => return Err(io::Error::other("unsupported image command")),
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::io::Result<()> {
    Err(std::io::Error::other("image builder requires Linux"))
}
