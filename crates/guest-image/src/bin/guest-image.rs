#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
mod manifest {
    //! Scenario-runtime manifest loader (issue #208, lane L2). The manifest
    //! names artifact files recorded by the artifact probe; every library
    //! must carry a sha256 pin, and byte equality is validated by the recipe.
    use serde::Deserialize;
    use sovereign_guest_image::{Payload, RuntimeApp, RuntimeLib};
    use std::collections::BTreeMap;
    use std::fs;
    use std::io;
    use std::path::Path;

    #[derive(Deserialize)]
    struct ManifestEntry {
        destination: String,
        source: String,
        #[serde(default)]
        sha256: Option<String>,
    }

    #[derive(Deserialize)]
    struct Manifest {
        interpreter: String,
        #[serde(default)]
        libraries: Vec<ManifestEntry>,
        #[serde(default)]
        scripts: Vec<ManifestEntry>,
        #[serde(default)]
        payloads: Vec<ManifestEntry>,
        #[serde(default)]
        interpreter_destination: Option<String>,
    }

    pub fn load(path: &Path) -> io::Result<RuntimeApp> {
        let manifest: Manifest =
            serde_json::from_str(&fs::read_to_string(path)?).map_err(io::Error::other)?;
        let interpreter = fs::read(&manifest.interpreter)?;
        let mut libraries = BTreeMap::new();
        for entry in &manifest.libraries {
            let Some(pin) = entry.sha256.as_deref() else {
                return Err(io::Error::other(format!(
                    "scenario library {} has no sha256 pin; a mutable reference is rejected",
                    entry.destination
                )));
            };
            libraries.insert(
                entry.destination.clone(),
                RuntimeLib {
                    bytes: fs::read(&entry.source)?,
                    pin: pin.to_string(),
                },
            );
        }
        let mut scripts = BTreeMap::new();
        for entry in &manifest.scripts {
            scripts.insert(entry.destination.clone(), fs::read(&entry.source)?);
        }
        let runtime = RuntimeApp::new(interpreter, libraries, scripts)?;
        let mut runtime = runtime;
        for entry in &manifest.payloads {
            let Some(pin) = entry.sha256.as_deref() else {
                return Err(io::Error::other(format!(
                    "scenario payload {} has no sha256 pin; a mutable reference is rejected",
                    entry.destination
                )));
            };
            runtime = runtime.with_payload(
                &entry.destination,
                Payload {
                    bytes: fs::read(&entry.source)?,
                    pin: pin.to_string(),
                },
            )?;
        }
        if let Some(destination) = &manifest.interpreter_destination {
            runtime = runtime.with_interpreter_path(destination)?;
        }
        Ok(runtime)
    }
}

#[cfg(target_os = "linux")]
fn main() -> std::io::Result<()> {
    use sovereign_guest_image::{Inputs, Tools, build, check_tree, stage};
    use std::{fs, io, path::Path};
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if ![5, 6, 7, 9].contains(&args.len()) {
        return Err(io::Error::other(
            "expected build/check-tree tools busybox init destination [bridge | scenario-manifest | php vuln safe]",
        ));
    }
    let mut inputs = Inputs::new(fs::read(&args[2])?, fs::read(&args[3])?)?;
    match args.len() {
        6 | 7 | 9 => inputs = inputs.with_bridge(fs::read(&args[5])?)?,
        _ => {}
    }
    if args.len() == 7 {
        inputs = inputs.with_runtime_app(manifest::load(Path::new(&args[6]))?)?;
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
