#![forbid(unsafe_code)]
//! Issue #360: Dockerfile-derived least-privilege egress rules.

use sovereign::egress_rules::{DockerfileRefusal, derive_rules, generate_rules, parse_dockerfile};

fn spec() -> sovereign::egress_rules::DockerfileSpec {
    parse_dockerfile(
        "FROM python:3.12-slim\nRUN apt-get update && apt-get install -y curl\nRUN pip install torch==2.4.0\nEXPOSE 8080\n",
    )
    .expect("spec")
}

#[test]
fn parses_valid_dockerfile() {
    let spec = spec();
    assert_eq!(spec.base_image, "python:3.12-slim");
    assert!(spec.package_managers.contains(&"apt"));
    assert!(spec.package_managers.contains(&"pip"));
    assert_eq!(spec.exposed_ports, vec![8080]);
    assert!(spec.unknown_lines.is_empty());
}

#[test]
fn derives_rules_for_recognized_managers() {
    let rules = derive_rules(&spec());
    assert_eq!(rules.base_image, "python:3.12-slim");
    let hosts: Vec<&str> = rules.rules.iter().map(|r| r.host.as_str()).collect();
    assert!(hosts.contains(&"pypi.org"));
    assert!(hosts.contains(&"deb.debian.org"));
    assert_eq!(rules.exposed_ports, vec![8080]);
    // Least privilege: no rule is invented for unrecognized commands.
    assert!(rules.unknowns.is_empty());
}

#[test]
fn unrecognized_run_is_recorded_not_dropped() {
    let spec = parse_dockerfile(
        "FROM ubuntu:24.04\nRUN cargo build --release\nRUN git clone https://github.com/x/y.git\n",
    )
    .expect("spec");
    let rules = derive_rules(&spec);
    assert!(rules.rules.iter().any(|r| r.host == "crates.io"));
    assert_eq!(rules.unknowns, vec!["unrecognized RUN command"]);
}

#[test]
fn npm_and_cargo_rules_derive() {
    let spec = parse_dockerfile(
        "FROM node:20\nRUN npm install --save express\nRUN cargo add serde\nEXPOSE 3000\nEXPOSE 8080\nEXPOSE 3000\n",
    )
    .expect("spec");
    let rules = derive_rules(&spec);
    let hosts: Vec<&str> = rules.rules.iter().map(|r| r.host.as_str()).collect();
    assert!(hosts.contains(&"registry.npmjs.org"));
    assert!(hosts.contains(&"crates.io"));
    // Deduplicated + sorted ports.
    assert_eq!(rules.exposed_ports, vec![3000, 8080]);
}

#[test]
fn missing_from_refuses() {
    assert_eq!(
        parse_dockerfile("RUN apt-get update\nEXPOSE 80\n"),
        Err(DockerfileRefusal::MissingFrom)
    );
}

#[test]
fn empty_input_refuses() {
    assert_eq!(parse_dockerfile(""), Err(DockerfileRefusal::Empty));
    assert_eq!(parse_dockerfile("   \n\n"), Err(DockerfileRefusal::Empty));
}

#[test]
fn duplicate_from_refuses() {
    let body = "FROM a:1\nFROM b:2\n";
    assert_eq!(
        parse_dockerfile(body),
        Err(DockerfileRefusal::DuplicateFrom)
    );
}

#[test]
fn malformed_from_refuses() {
    let body = "FROM \n";
    assert_eq!(
        parse_dockerfile(body),
        Err(DockerfileRefusal::MalformedFrom)
    );
}

#[test]
fn malformed_expose_refuses() {
    let body = "FROM ubuntu:24.04\nEXPOSE not-a-port\n";
    assert_eq!(
        parse_dockerfile(body),
        Err(DockerfileRefusal::MalformedExpose)
    );
}

#[test]
fn expose_0_refuses() {
    let body = "FROM ubuntu:24.04\nEXPOSE 0\n";
    assert_eq!(
        parse_dockerfile(body),
        Err(DockerfileRefusal::MalformedExpose)
    );
}

#[test]
fn dockerfile_carries_no_echo() {
    let rules =
        generate_rules("FROM python:3.12-slim\nRUN pip install torch\nEXPOSE 8080\n").unwrap();
    assert_eq!(rules.base_image, "python:3.12-slim");
    assert!(!format!("{rules:?}").contains("torch"));
}

#[test]
fn comments_and_blank_lines_are_ignored() {
    let spec = parse_dockerfile(
        "# comment\nFROM python:3.12-slim\n\nRUN pip install x\n# another comment\nEXPOSE 8080\n",
    )
    .expect("spec");
    assert_eq!(spec.base_image, "python:3.12-slim");
    assert_eq!(spec.exposed_ports, vec![8080]);
}

#[test]
fn refusal_classes_are_stable() {
    assert_eq!(DockerfileRefusal::TooLarge.class(), "dockerfile_too_large");
    assert_eq!(DockerfileRefusal::Empty.class(), "dockerfile_empty");
    assert_eq!(DockerfileRefusal::MissingFrom.class(), "missing_from");
    assert_eq!(DockerfileRefusal::MalformedFrom.class(), "malformed_from");
    assert_eq!(
        DockerfileRefusal::MalformedExpose.class(),
        "malformed_expose"
    );
    assert_eq!(DockerfileRefusal::DuplicateFrom.class(), "duplicate_from");
}
