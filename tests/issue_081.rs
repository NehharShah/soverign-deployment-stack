#![forbid(unsafe_code)]
//! Acceptance tests for issue #81 / work item 081: the dependency and
//! supply-chain hardening policy — audited pins, allowed sources and
//! licenses, advisory handling, the tool-update process, and no
//! TLS/checksum override. A known-advisory record, a source
//! substitution or an unapproved license BLOCKS the gates.

use std::fs;
use std::path::Path;

fn root() -> &'static str {
    env!("CARGO_MANIFEST_DIR")
}

fn read(path: &str) -> String {
    fs::read_to_string(Path::new(root()).join(path)).expect("the policy file exists")
}

// ---------------------------------------------------------------------------
// Pins: exact, reviewed.
// ---------------------------------------------------------------------------

#[test]
fn direct_dependencies_are_exactly_pinned() {
    let toml = read("Cargo.toml");
    // The exact-pin discipline on the named criticals.
    for pin in [
        "cedar-policy = { version = \"=4.15.0\"",
        "httparse = \"=1.10.1\"",
        "hmac = \"=0.12.1\"",
    ] {
        assert!(toml.contains(pin), "missing exact pin {pin:?}");
    }
    // No bare (unpinned) version DEPENDENCY specs in the root
    // manifest: inside [dependencies]/[dev-dependencies], every
    // version = ... carries an LHS '='. The [package] section's own
    // version = "0.0.1" is exempt (that is the crate's identity, not
    // a dependency).
    let mut section = String::new();
    for line in toml.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed.to_owned();
            continue;
        }
        if trimmed.starts_with('#') || !trimmed.contains("version = \"") {
            continue;
        }
        let is_dependency_section = section == "[dependencies]"
            || section == "[dev-dependencies]"
            || section.starts_with("[dependencies.");
        if is_dependency_section {
            assert!(
                trimmed.contains("version = \"="),
                "an unpinned dependency version spec found: {trimmed}"
            );
        }
    }
    // The workspace member crates pin each other exactly.
    let transport = read("crates/transport/Cargo.toml");
    assert!(transport.contains("sovereign = { version = \"=0.0.1\", path = \"../..\" }"));
    // The 077 dev-dependency carries the pinned version (the fresh
    // wildcard-ban class).
    assert!(
        toml.contains("sovereign-protocol = { version = \"=0.0.1\", path = \"crates/protocol\" }")
    );
}

// ---------------------------------------------------------------------------
// Sources: crates.io only, no git deps, the isolation model.
// ---------------------------------------------------------------------------

#[test]
fn sources_are_locked_to_crates_io_and_the_research_crates_are_isolated() {
    let deny = read("deny.toml");
    assert!(deny.contains("unknown-registry = \"deny\""));
    assert!(deny.contains("unknown-git = \"deny\""));
    assert!(deny.contains("allow-registry = [\"https://github.com/rust-lang/crates.io-index\"]"));
    assert!(deny.contains("allow-git = []"));
    // The workspace has no git dependencies (the lockfile is audited;
    // Cargo.toml cannot name git sources).
    let toml = read("Cargo.toml");
    assert!(!toml.contains("git = "));
    // The research crates' isolation: their own deny.toml + lock files
    // audited by the same gates script.
    let deps = read("scripts/dependencies.sh");
    for isolated in ["tests/kvm/vsock-guest", "tests/research/cedar-eval"] {
        assert!(
            deps.contains(&format!("{isolated}/Cargo.toml")),
            "the gate misses the isolated crate {isolated}"
        );
        assert!(
            deps.contains(&format!("{isolated}/Cargo.lock")),
            "the audit misses the isolated lock {isolated}"
        );
    }
}

// ---------------------------------------------------------------------------
// Licenses: the allow-list and the per-crate reasoned exceptions.
// ---------------------------------------------------------------------------

#[test]
fn licenses_are_allow_listed_with_reasoned_exceptions() {
    let deny = read("deny.toml");
    assert!(deny.contains("allow = [\"Apache-2.0\", \"MIT\", \"BSD-3-Clause\"]"));
    // Every exception carries a written reason.
    for exception in [
        "unicode-ident",
        "unicode-normalization",
        "ar_archive_writer",
        "foldhash",
    ] {
        assert!(deny.contains(exception), "exception {exception:?} missing");
    }
    assert!(deny.contains("[[licenses.exceptions]]"));
    // The confidence threshold is explicit.
    assert!(deny.contains("confidence-threshold = 0.93"));
    // The multi-version ban is deny+skipped-with-reason.
    assert!(deny.contains("multiple-versions = \"deny\""));
    assert!(deny.contains("[[bans.skip]]"));
}

// ---------------------------------------------------------------------------
// Advisory handling: the known-advisory fixture is live and reasoned.
// ---------------------------------------------------------------------------

#[test]
fn the_advisory_fixture_is_reasoned_and_yanked_denies() {
    let deny = read("deny.toml");
    assert!(deny.contains("yanked = \"deny\""));
    // The known-advisory fixture: the measured, version-scoped,
    // re-review-committed ignore (RUSTSEC-2026-0543).
    assert!(deny.contains("RUSTSEC-2026-0543"));
    assert!(
        deny.contains("MEASURED, not assumed"),
        "the ignore carries the measured-reason discipline"
    );
    assert!(deny.contains("revisit this ignore on every bump"));
    // The audit gates run on every lockfile.
    let deps = read("scripts/dependencies.sh");
    assert!(deps.contains("cargo audit --file Cargo.lock"));
    // The policy doc states the new-advisory CI block.
    let doc = read("docs/enterprise/supply-chain.md");
    assert!(doc.contains("A NEW advisory for a pinned crate FAILS CI"));
}

// ---------------------------------------------------------------------------
// TLS/checksum overrides: THE OVERRIDE BAN (structurally).
// ---------------------------------------------------------------------------

fn scan_for_cargo_config(directory: &Path) {
    for entry in fs::read_dir(directory).expect("root readable") {
        let entry = entry.expect("entry readable");
        let path = entry.path();
        if path.is_dir() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let is_dot_but_cargo = name.starts_with('.') && name != ".cargo";
            let is_build_dir = name == "target" || name == "node_modules";
            if is_build_dir || is_dot_but_cargo {
                continue;
            }
            scan_for_cargo_config(&path);
        } else if let Some(name) = path.file_name().and_then(|n| n.to_str())
            && name == "config.toml"
        {
            let parent = path
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|p| p.to_str());
            if parent == Some(".cargo") {
                panic!("an override config.toml exists at {}", path.display());
            }
        }
    }
}

#[test]
fn no_tls_or_checksum_override_exists() {
    // No .cargo/config.toml anywhere in the repo (the only place a
    // TLS/certificate/registry override could live).
    scan_for_cargo_config(Path::new(root()));
    // And the policy document states the ban.
    let doc = read("docs/enterprise/supply-chain.md");
    assert!(doc.contains("NO `.cargo/config.toml` exists in the repo"));
    assert!(doc.contains("checksums are not stripped"));
}

// ---------------------------------------------------------------------------
// The tool-update process and the CI ordering.
// ---------------------------------------------------------------------------

#[test]
fn the_tool_update_process_is_locked_and_ordered() {
    let deps = read("scripts/dependencies.sh");
    // The gates run --locked (the lockfile is the reviewed artifact).
    assert!(deps.contains("--locked"));
    // Ordering: deny before audit in every pair.
    let deny_positions: Vec<_> = deps
        .lines()
        .enumerate()
        .filter(|(_, line)| line.contains("cargo deny"))
        .map(|(index, _)| index)
        .collect();
    let audit_positions: Vec<_> = deps
        .lines()
        .enumerate()
        .filter(|(_, line)| line.contains("cargo audit"))
        .map(|(index, _)| index)
        .collect();
    assert_eq!(deny_positions.len(), audit_positions.len());
    for (deny_index, audit_index) in deny_positions.iter().zip(audit_positions.iter()) {
        assert!(
            deny_index < audit_index,
            "deny must precede audit per crate"
        );
    }
    // The policy document's ordering claim.
    let doc = read("docs/enterprise/supply-chain.md");
    assert!(
        doc.contains("a known-advisory\nor unapproved license or a source substitution fails LAST")
    );
    assert!(doc.contains("the failure BLOCKS the merge"));
}

// ---------------------------------------------------------------------------
// INV-014 classification.
// ---------------------------------------------------------------------------

#[test]
fn the_policy_classification_is_honest() {
    let doc = read("docs/enterprise/supply-chain.md");
    assert!(doc.contains("Status (INV-014): the POLICY and the\ngates are ENFORCED"));
    assert!(doc.contains("future advisories' specifics are UNKNOWN"));
    assert!(doc.contains("any\ndocumented exception is measured, version-scoped and re-reviewed"));
    // The pinned-exact rule is stated in the doc too.
    assert!(doc.contains("Every direct dependency in the root `Cargo.toml` is pinned EXACTLY"));
}
