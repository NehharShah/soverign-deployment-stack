#![forbid(unsafe_code)]
//! Acceptance tests for issue #81 / work item 081: the dependency and
//! supply-chain hardening policy — audited pins, allowed sources and
//! licenses, advisory handling, the tool-update process, and no
//! TLS/checksum override. A known-advisory record, a source
//! substitution or an unapproved license BLOCKS the gates.

use std::collections::BTreeSet;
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

/// The structural exact-pin scanner, shared by the root and member
/// manifests and exercised by the canary test. Inside every dependency
/// section ([dependencies], [dev-dependencies], [build-dependencies]
/// and their dotted/target variants, INCLUDING dotted child-table
/// declarations like `[dependencies.some-dep]`) every dependency must
/// carry an EXACT version pin — either the shorthand `name = "=x.y.z"`
/// or an inline table with `version = "=x.y.z"`, or, inside a child
/// table, the version FIELD line itself. A [package] section's own
/// `version = "x.y.z"` is the crate's identity, not a dependency, and
/// stays outside the scanned scopes. A path-only dep with no exact
/// version is a violation too (the exact-pin rule is unconditional).
/// Returns the number of version specs actually checked, so a caller
/// can prove the scan VISITED entries instead of passing vacuously.
///
/// The classification is comment-safe (a trailing comment after a
/// section header cannot desync the state) and covers every dotted
/// shape: [workspace.dependencies.*], [target.'cfg(..)'.dependencies.*]
/// and [dependencies.*] child tables — the fresh review demonstrated a
/// bypass in each. A [patch.*] or [replace] table is rejected outright
/// (the accepted policy has NO source substitution surface).
fn check_exact_pins(manifest: &str) -> usize {
    const DEP_SECTIONS: &[&str] = &["dependencies", "dev-dependencies", "build-dependencies"];
    let mut in_dependency_section = false;
    // Inside a dotted CHILD table ([dependencies.some-dep]) the
    // dependency's fields are the entry keys, so the exact-pin check
    // applies to the `version` field line itself.
    let mut child_table = false;
    let mut checked = 0usize;
    for line in manifest.lines() {
        // COMMENT-STRIPOFF before classification: state fidelity to
        // what Cargo parses. (A '#' inside a string value would be
        // over-stripped — conservative direction: that can only
        // ADD a violation, never hide one.)
        let code = match line.split('#').next() {
            Some(code) => code.trim(),
            None => "",
        };
        if code.is_empty() {
            continue;
        }
        // Header classification runs BEFORE any '=' entry handling: a
        // section header carries no '=' and would be skipped by it,
        // leaving every entry unvisited (the vacuous-scan failure the
        // canary below pins shut).
        if code.starts_with('[') && code.ends_with(']') {
            let header = &code[1..code.len() - 1];
            // De-quote each segment: TOML quoted keys are
            // identity-equal to their bare spelling (["dependencies"]
            // IS [dependencies]) — the review probed a quoted header
            // smuggling a lenient dep past the unquoted comparison.
            let segments: Vec<&str> = header
                .split('.')
                .map(|segment| {
                    let s = segment.trim();
                    s.trim_matches(|c| c == '"' || c == '\'')
                })
                .collect();
            let family_pos = segments
                .iter()
                .position(|segment| DEP_SECTIONS.contains(segment));
            // NO source-substitution table may exist at all (in any
            // dotted position — target-scoped patches included).
            assert!(
                !segments
                    .iter()
                    .any(|segment| *segment == "patch" || *segment == "replace"),
                "a [patch]/[replace] source-substitution table is present: [{header}]"
            );
            match family_pos {
                // The family itself is the section: entries are
                // `name = spec` lines (dotted child name tables route
                // through the child-table arm below).
                Some(pos) if pos + 1 == segments.len() => {
                    in_dependency_section = true;
                    child_table = false;
                }
                // A dep-family segment in a NON-final position: a child
                // table ([workspace.dependencies.x], [target.'cfg'.
                // dependencies.x], [dependencies.x]) — entries are the
                // dependency's fields.
                Some(pos) => {
                    in_dependency_section = true;
                    child_table = pos + 1 < segments.len();
                }
                None => {
                    in_dependency_section = false;
                    child_table = false;
                }
            }
            continue;
        }
        if !in_dependency_section {
            continue;
        }
        let Some((name, spec)) = code.split_once('=') else {
            continue;
        };
        let name = name.trim();
        if child_table && name != "version" {
            continue; // other child-table fields (features, paths) pin nothing
        }
        let spec = spec.trim();
        let exact = spec.starts_with("\"=") || spec.contains("version = \"=");
        assert!(
            exact,
            "dependency `{}` without an exact-pinned version spec: {code}",
            name
        );
        checked += 1;
    }
    checked
}

#[test]
fn direct_dependencies_are_exactly_pinned() {
    let toml = read("Cargo.toml");
    // The exact-pin discipline on the named criticals.
    for pin in [
        "cedar-policy = { version = \"=4.15.0\"",
        "httparse = \"=1.10.1\"",
        "hmac = \"=0.12.1\"",
        "sha2 = \"=0.10.9\"",
        "serde = \"=1.0.229\"",
        "serde_json = \"=1.0.154\"",
    ] {
        assert!(toml.contains(pin), "missing exact pin {pin:?}");
    }
    // NO lenient-spec exception is disclosed anywhere: the review found
    // the caret-shaped specs (sha2/serde/serde_json at the root, plus
    // the four member-crate caret specs the first pass missed) and they
    // were all closed as exact pins. The scan must VISIT entries — an
    // in_range count proves it is running over the real manifest.
    let checked = check_exact_pins(&toml);
    assert!(
        checked >= 7,
        "the structural scan checked only {checked} entries — it must \
         visit every root dependency entry (6 [dependencies] + the 077 \
         dev-dep >= 7)"
    );
    // The workspace member crates pin each other exactly.
    let transport = read("crates/transport/Cargo.toml");
    assert!(transport.contains("sovereign = { version = \"=0.0.1\", path = \"../..\" }"));
    // And their EXTERNAL dependency specs carry exact pins too — the
    // workspace members resolve through the SAME single lockfile, so a
    // lenient member spec would be a silent path around the root's
    // exact-pin rule. The shared scanner covers BOTH entry shapes
    // (shorthand and inline table) in the member manifests.
    for member in [
        "crates/transport",
        "crates/protocol",
        "crates/guest-image",
        "crates/guest-bridge",
    ] {
        let manifest = read(&format!("{member}/Cargo.toml"));
        let member_checked = check_exact_pins(&manifest);
        assert!(
            member_checked >= 1,
            "the member scan visited no dependency entries in {member}"
        );
    }
    // The 077 dev-dependency carries the pinned version (the fresh
    // wildcard-ban class).
    assert!(
        toml.contains("sovereign-protocol = { version = \"=0.0.1\", path = \"crates/protocol\" }")
    );
}

#[test]
fn the_exact_pin_scan_rejects_hostile_manifests() {
    // The scanner's canary: a hostile manifest with an unpinned entry
    // in EVERY dependency-section shape MUST panic, and the benign one
    // must report its visited entries. This pins shut the vacuous-scan
    // failure mode (the first structural version classified headers
    // after the '=' guard and visited nothing while staying green).
    let panics = |manifest: &str| {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| check_exact_pins(manifest)))
            .is_err()
    };
    // Caret shorthand in [dependencies].
    assert!(panics("[dependencies]\nevil = \"0.1\""));
    // Float range shorthand in [dev-dependencies].
    assert!(panics("[dev-dependencies]\nevil = \"^1\""));
    // A target-specific dependency section.
    assert!(panics("[target.'cfg(unix)'.dependencies]\nevil = \"1\""));
    // A path-only dep with no exact version.
    assert!(panics(
        "[dependencies]\nevil = { path = \"../no-version\" }"
    ));
    // A prerelease float in an inline table.
    assert!(panics(
        "[dependencies]\nevil = { version = \"2.0-rc\", features = [] }"
    ));
    // A dotted CHILD-table declaration with a lenient version FIELD
    // ([dependencies.evildep] as a full table, not an inline one).
    assert!(panics(
        "[dependencies.evildep]\nversion = \"1\"\nfeatures = []"
    ));
    assert!(panics("[dev-dependencies.evildep]\nversion = \"^1\""));
    // A build-dependencies section (build-plane input, equally pinned).
    assert!(panics("[build-dependencies]\nevil = \"1\""));
    // The R4 review bypasses, each as a canary:
    // A child table under [workspace.dependencies].
    assert!(panics(
        "[workspace.dependencies.evildep]\nversion = \"0.2\""
    ));
    // A target-scoped child table.
    assert!(panics(
        "[target.'cfg(unix)'.dependencies.evildep]\nversion = \"0.2\""
    ));
    // A section header with a TRAILING COMMENT must not desync the
    // state (the review bypass: the commented header kept the previous
    // scope, hiding the entry).
    assert!(panics(
        "[features]\n# nothing\n\n[dependencies] # exact pins\nevil = \"0.2\""
    ));
    // A source-substitution table is refused in any dotted position.
    assert!(panics(
        "[patch.crates-io]\nevildep = { path = \"../evil\" }"
    ));
    assert!(panics("[replace]\nevildep = \"0.1\""));
    assert!(panics(
        "[target.'cfg(unix)'.patch.crates-io]\nx = { path = 'p' }"
    ));
    // QUOTED header keys are identity-equal in TOML — they must be
    // de-quoted before classification (the re-review probe).
    assert!(panics("['dependencies']\nlibc = \"0.2\""));
    assert!(panics("[\"dependencies\"]\nlibc = \"0.2\""));
    assert!(panics("['patch']\nx = 'p'"));
    // The benign shapes stay green WITH a proven visited count —
    // including the exact child-table version field AND a
    // comment-bearing header (state stays honest).
    let benign = "[package]\nname = \"x\"\nversion = \"0.1.0\"\n\n\
                  [dependencies]\nfoo = \"=1.0.0\"\n\
                  bar = { version = \"=2.0.0\", path = \"../bar\" }\n\n\
                  [dev-dependencies]\nbaz = \"=0.0.1\"\n\n\
                  [dependencies.qux-dep]\nversion = \"=2.0.1\"\n\n\
                  [features]\n# nothing\n\n[dependencies] # pins\nquux = \"=9.9.9\"\n";
    assert!(!panics(benign));
    assert_eq!(
        check_exact_pins(benign),
        5,
        "the scan must visit all 5 version specs"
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
    // No manifest ANYWHERE names a git dependency (the lockfiles are
    // audited; a manifest cannot name a git source). The check is
    // spacing-insensitive (`git=` defeats the spaced form) and spans
    // root, members, both isolated crates AND the kani spike — the
    // review demonstrated the spaced-substring form missing the
    // `git="..."` spelling and the out-of-workspace manifests.
    let manifests: Vec<String> = {
        let mut v = vec!["Cargo.toml".to_string()];
        v.extend(
            ["transport", "protocol", "guest-image", "guest-bridge"]
                .map(|member| format!("crates/{member}/Cargo.toml")),
        );
        v.extend([
            "tests/kvm/vsock-guest/Cargo.toml".to_string(),
            "tests/research/cedar-eval/Cargo.toml".to_string(),
            "tests/research/kani/Cargo.toml".to_string(),
        ]);
        v
    };
    for manifest in &manifests {
        let toml = read(manifest);
        let comment_stripped: String = toml
            .lines()
            .map(|line| line.split('#').next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n");
        let flattened = comment_stripped.replace(' ', "");
        assert!(!flattened.contains("git="), "{manifest} names a git source");
    }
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
// Advisory handling: the known-advisory fixture is live, reasoned and
// drift-proofed in BOTH directions.
// ---------------------------------------------------------------------------
/// The RUSTSEC ids carrying a reasoned record in deny.toml. The scan
/// is COMMENT-STRIPPED (a quoted id inside a comment is not a record),
/// spacing-insensitive (id="RUSTSEC-x" is a real record), and handles
/// BOTH TOML string spellings (basic double-quote and literal
/// single-quote are equally real records) plus the unicode-escaped
/// hyphen form cargo-deny honors.
fn deny_toml_record_ids(deny: &str) -> BTreeSet<String> {
    let comment_stripped = deny
        .lines()
        .map(|line| line.split('#').next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n")
        .replace("\\u002d", "-");
    let mut ids = BTreeSet::new();
    for quote in ['"', '\''] {
        let mut index = 0usize;
        while let Some(start_rel) = comment_stripped[index..].find(quote) {
            let start = index + start_rel + 1;
            let Some(end_rel) = comment_stripped[start..].find(quote) else {
                break;
            };
            let token = &comment_stripped[start..start + end_rel];
            if token.starts_with("RUSTSEC-") {
                ids.insert(token.to_owned());
            }
            index = start + end_rel + 1;
        }
    }
    ids
}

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
    // The audit gates are HONEST: `-D warnings` makes every
    // advisory-class finding (unmaintained, yanked) deny-level, and
    // the ONLY tolerated ids are the explicitly ignored ones.
    let deps = read("scripts/dependencies.sh");
    assert!(deps.contains("cargo audit --file Cargo.lock"));
    assert!(
        deps.contains("-D warnings"),
        "audit warnings must be deny-level, not silently allowed"
    );
    // THE DRIFT PIN, in BOTH directions: the set of `--ignore` ids
    // across the audit gates must EQUAL the set of reasoned records in
    // deny.toml. `--ignore` flags not backed by a record fail (an
    // advisory silently tolerated); records with no gate flag fail
    // (a dead record proving nothing). Every `cargo audit` invocation
    // additionally mirrors the FULL record set, so no gate runs
    // un-armed.
    let record_ids = deny_toml_record_ids(&deny);
    assert!(
        !record_ids.is_empty(),
        "the reasoned advisory-ignore records are present in deny.toml"
    );
    let mut gate_ids = BTreeSet::new();
    for audit_line in deps.lines().filter(|line| line.contains("cargo audit")) {
        let mut line_ids = BTreeSet::new();
        let mut rest: &str = audit_line;
        while let Some(anchor) = rest.find("--ignore RUSTSEC-") {
            let after = &rest[anchor + "--ignore ".len()..];
            let id = after.split_whitespace().next().expect("the id token");
            line_ids.insert(id.trim_end_matches(',').to_owned());
            rest = &rest[anchor + "--ignore ".len() + id.len()..];
        }
        assert!(
            line_ids.is_superset(&record_ids),
            "an audit gate runs un-armed against the recorded ignores: {audit_line}"
        );
        gate_ids.extend(line_ids);
    }
    assert_eq!(
        gate_ids, record_ids,
        "the audit gate flags and the deny.toml reasoned records have drifted"
    );
    // The policy doc states the new-advisory CI block.
    let doc = read("docs/enterprise/supply-chain.md");
    assert!(doc.contains("A NEW advisory for a pinned crate FAILS CI"));
}

// ---------------------------------------------------------------------------
// TLS/checksum overrides: THE OVERRIDE BAN (structurally).
// ---------------------------------------------------------------------------

fn scan_for_cargo_config(directory: &Path) {
    for entry in fs::read_dir(directory).expect("the scanned directory is readable") {
        let entry = entry.expect("entry readable");
        let path = entry.path();
        let file_type = entry.file_type().expect("the entry type is readable");
        let is_symlink = file_type.is_symlink();
        let is_dir = file_type.is_dir();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_owned();
        // A SYMLINKED `.cargo` (or a symlinked config file under one) is
        // an override surface itself: the review demonstrated a symlinked
        // `.cargo -> /outside` producing a full registry-replacement/TLS
        // surface invisible to an un-following scan. Committed symlinks
        // of that shape are refused outright.
        if is_symlink && name.to_lowercase() == ".cargo" {
            panic!(
                "a SYMLINKED .cargo exists at {} — the review-demonstrated \
                 registry/TLS override surface",
                path.display()
            );
        }
        if is_symlink
            && matches!(name.as_str(), "config" | "config.toml")
            && path
                .parent()
                .and_then(|p| p.file_name())
                .is_some_and(|p| p == ".cargo")
        {
            panic!(
                "a symlinked cargo override config exists at {}",
                path.display()
            );
        }
        if is_dir {
            // The build output (never authored) and git internals are
            // skipped; every OTHER directory — dot-dirs included — is
            // scanned, so a nested .cargo escapes nothing. Symlinked
            // dirs are NOT followed for recursion (loop-safety); the
            // refusal above already covers the .cargo-shaped escape.
            if matches!(name.as_str(), ".git" | "target" | "node_modules") {
                continue;
            }
            scan_for_cargo_config(&path);
        } else if matches!(name.to_lowercase().as_str(), "config.toml" | "config") {
            // Cargo honors BOTH `.cargo/config` and
            // `.cargo/config.toml`; either is an override surface.
            let parent_is_cargo = path
                .parent()
                .and_then(|p| p.to_str())
                .is_some_and(|p| p.to_lowercase() == ".cargo");
            if parent_is_cargo {
                panic!(
                    "a cargo override config exists at {} (the TLS/certificate/checksum/registry-replacement surface)",
                    path.display()
                );
            }
        }
    }
}

#[test]
fn no_tls_or_checksum_override_exists() {
    // No `.cargo/config`/`.cargo/config.toml` anywhere in the repo
    // (the repo-local TLS/certificate/registry-override surface; the
    // scanner walks every directory including nested dot-dirs and
    // checks both filename spellings). A host-level CARGO_HOME config
    // is OUTSIDE the repository: it is environment, not a file the
    // diff can smuggle in, and is disclosed as such in the policy doc.
    scan_for_cargo_config(Path::new(root()));
    // And the policy document states the ban.
    let doc = read("docs/enterprise/supply-chain.md");
    assert!(doc.contains("NO `.cargo/config.toml` exists in the repo"));
    assert!(doc.contains("checksums are not stripped"));
}

// ---------------------------------------------------------------------------
// The tool-update process and the CI blocking.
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
    // The CI blocking claim, stated as the workflow actually runs it:
    // the check script (fmt/clippy/tests/docs) and the dependency
    // gates are separate jobs; the delivery job requires BOTH, so the
    // dependencies verdict BLOCKS the merge.
    let doc = read("docs/enterprise/supply-chain.md");
    assert!(doc.contains("the workflow runs the dependency gates as\ntheir own required job and the delivery job requires BOTH, so a\nknown-advisory or unapproved license or source substitution BLOCKS\nthe merge"));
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
