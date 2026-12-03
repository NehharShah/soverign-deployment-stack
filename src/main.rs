#![forbid(unsafe_code)]

use std::{env, ffi::OsString, io::Read, path::Path, process::ExitCode};

const HELP: &str = "Sovereign bootstrap CLI

Usage: sovereign [--help | --version]
       sovereign init <metadata-file>
       sovereign dev
       sovereign learn

init detects supported app metadata (package.json) and prints a reviewable
candidate policy document to stdout. It writes no file: the candidate is
never a policy, carries an empty approved set, and requires explicit human
review.

learn prints the OBSERVED candidate report for development usage
observations. The report records what was observed with provenance and
claims neither completeness nor permission; the CLI starts from an empty
observation set.

Runtime, deployment, and policy-approval commands are not implemented.";

#[derive(Debug, PartialEq)]
enum Command {
    Help,
    Version,
    Init { metadata: OsString },
    Dev,
    Learn,
}

fn parse(args: &[OsString]) -> Result<Command, &'static str> {
    match args {
        [] => Ok(Command::Help),
        [arg] if arg == "--help" || arg == "-h" => Ok(Command::Help),
        [arg] if arg == "--version" || arg == "-V" => Ok(Command::Version),
        [verb, metadata] if verb == "init" && !metadata.is_empty() => Ok(Command::Init {
            metadata: metadata.clone(),
        }),
        [verb] if verb == "dev" => Ok(Command::Dev),
        [verb] if verb == "learn" => Ok(Command::Learn),
        _ => Err(
            "unsupported command or arguments; this bootstrap provides --help, --version and init <metadata-file>",
        ),
    }
}

/// Generate and print the reviewable candidate; no file is written, so a
/// user policy cannot be overwritten by construction. Error messages name
/// the refusal class only — user values are never echoed.
fn run_init(metadata: &OsString) -> ExitCode {
    // Read at most one byte past the accepted bound: an oversized (or
    // endless) input is refused without ever being fully absorbed.
    let limit = u64::try_from(sovereign::candidate::MAX_METADATA_BYTES)
        .map(|max| max + 1)
        .unwrap_or(u64::MAX);
    let file = match std::fs::File::open(metadata) {
        Ok(file) => file,
        Err(_) => {
            eprintln!("init: cannot read the metadata file");
            return ExitCode::from(2);
        }
    };
    let mut bytes = Vec::new();
    if file.take(limit).read_to_end(&mut bytes).is_err() {
        eprintln!("init: cannot read the metadata file");
        return ExitCode::from(2);
    }
    if bytes.len() > sovereign::candidate::MAX_METADATA_BYTES {
        eprintln!(
            "init: metadata exceeds the maximum accepted size of {} bytes",
            sovereign::candidate::MAX_METADATA_BYTES
        );
        return ExitCode::from(2);
    }
    // Exact file-name detection; a non-UTF-8 file name can never equal
    // "package.json", so it is unsupported without echoing anything.
    let kind = Path::new(metadata)
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .map(sovereign::candidate::MetadataKind::from_filename)
        .unwrap_or(sovereign::candidate::MetadataKind::Unsupported);
    let app = match sovereign::candidate::DetectedApp::detect(&kind, &bytes) {
        Ok(app) => app,
        Err(error) => {
            eprintln!("init: {error}");
            return ExitCode::from(2);
        }
    };
    let candidate = sovereign::candidate::Candidate::generate(&app);
    let json = match candidate.to_json() {
        Ok(json) => json,
        Err(error) => {
            eprintln!("init: {error}");
            return ExitCode::from(2);
        }
    };
    println!("{json}");
    ExitCode::SUCCESS
}

/// Print the DEGRADED dev-isolation record: the explicit local adapter
/// run record with the concrete production differences. `sovereign dev`
/// never claims production equivalence, and there is no flag that could
/// feed it a production failure as a rescue path (the library's
/// `FallbackDenied` gate is only reachable through the API surface that
/// future runtime wiring will call — this CLI creates the explicit
/// request only).
fn run_dev() -> ExitCode {
    match sovereign::devprofile::LocalDevIsolation::activate(
        sovereign::devprofile::DevRequest::explicit(),
        false,
        Vec::new(),
    ) {
        Ok(profile) => {
            println!("{}", profile.run_record());
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("dev: {error}");
            ExitCode::from(2)
        }
    }
}

/// Print the OBSERVED candidate report: what development usage was
/// observed, with provenance. The CLI starts from an empty observation
/// set (observations accumulate through the library surface); the
/// report claims neither completeness nor permission (INV-014).
fn run_learn() -> ExitCode {
    match sovereign::learn::ObservationLog::new("host-dev") {
        Ok(log) => {
            println!("{}", log.report());
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("learn: {error}");
            ExitCode::from(2)
        }
    }
}

fn main() -> ExitCode {
    match parse(&env::args_os().skip(1).collect::<Vec<_>>()) {
        Ok(Command::Help) => println!("{HELP}"),
        Ok(Command::Version) => println!("sovereign {}", env!("CARGO_PKG_VERSION")),
        Ok(Command::Init { metadata }) => return run_init(&metadata),
        Ok(Command::Dev) => return run_dev(),
        Ok(Command::Learn) => return run_learn(),
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::{Command, parse};
    use std::ffi::OsString;

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[test]
    fn accepts_only_documented_help_and_version_forms() {
        for input in [vec![], args(&["--help"]), args(&["-h"])] {
            assert_eq!(parse(&input), Ok(Command::Help));
        }
        for input in [args(&["--version"]), args(&["-V"])] {
            assert_eq!(parse(&input), Ok(Command::Version));
        }
    }

    #[test]
    fn init_takes_exactly_one_metadata_argument() {
        assert_eq!(
            parse(&args(&["init", "package.json"])),
            Ok(Command::Init {
                metadata: OsString::from("package.json"),
            })
        );
        for input in [
            args(&["init"]),
            args(&["init", "a", "b"]),
            args(&["init", ""]),
        ] {
            assert!(parse(&input).is_err(), "accepted {input:?}");
        }
    }

    #[test]
    fn rejects_unknown_commands_and_extra_arguments() {
        for input in [
            args(&["deploy"]),
            args(&["prove"]),
            args(&["--help", "deploy"]),
            args(&["--version", "--help"]),
            args(&["--"]),
            args(&[""]),
        ] {
            assert!(parse(&input).is_err(), "accepted {input:?}");
        }
    }
}
