#![forbid(unsafe_code)]

use std::{env, ffi::OsString, process::ExitCode};

const HELP: &str = "Sovereign bootstrap CLI

Usage: sovereign [--help | --version]

Runtime, policy, and deployment commands are not implemented.";

#[derive(Debug, PartialEq)]
enum Command {
    Help,
    Version,
}

fn parse(args: &[OsString]) -> Result<Command, &'static str> {
    match args {
        [] => Ok(Command::Help),
        [arg] if arg == "--help" || arg == "-h" => Ok(Command::Help),
        [arg] if arg == "--version" || arg == "-V" => Ok(Command::Version),
        _ => Err(
            "unsupported command or arguments; this bootstrap provides only --help and --version",
        ),
    }
}

fn main() -> ExitCode {
    match parse(&env::args_os().skip(1).collect::<Vec<_>>()) {
        Ok(Command::Help) => println!("{HELP}"),
        Ok(Command::Version) => println!("sovereign {}", env!("CARGO_PKG_VERSION")),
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
