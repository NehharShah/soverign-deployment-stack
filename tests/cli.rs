#![forbid(unsafe_code)]

use std::process::Command;

#[test]
fn help_explains_that_runtime_is_unimplemented() {
    let output = Command::new(env!("CARGO_BIN_EXE_sovereign"))
        .arg("--help")
        .output()
        .expect("start CLI");
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let text = String::from_utf8(output.stdout).expect("UTF-8 help");
    assert!(text.contains("Usage: sovereign"));
    assert!(text.contains("not implemented"));
}

#[test]
fn version_matches_package_metadata() {
    let output = Command::new(env!("CARGO_BIN_EXE_sovereign"))
        .arg("--version")
        .output()
        .expect("start CLI");
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    assert_eq!(
        output.stdout,
        format!("sovereign {}\n", env!("CARGO_PKG_VERSION")).as_bytes()
    );
}

#[test]
fn product_commands_fail_without_success_output() {
    // `dev` was promoted to a real DEGRADED command by issue #56; the
    // rest remain unimplemented.
    for command in ["deploy", "prove", "build"] {
        let output = Command::new(env!("CARGO_BIN_EXE_sovereign"))
            .arg(command)
            .output()
            .expect("start CLI");
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(
            String::from_utf8(output.stderr)
                .unwrap()
                .contains("unsupported")
        );
    }
}

#[cfg(unix)]
#[test]
fn non_utf8_arguments_fail_without_panicking() {
    use std::os::unix::ffi::OsStringExt;
    let output = Command::new(env!("CARGO_BIN_EXE_sovereign"))
        .arg(std::ffi::OsString::from_vec(vec![0xff]))
        .output()
        .expect("start CLI");
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
}
