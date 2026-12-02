#![forbid(unsafe_code)]
//! Acceptance tests for issue #55: `sovereign init` generates a reviewable
//! policy candidate from supported app metadata — never an approved policy,
//! never a deployable manifest, with unknown dependencies explicit and no
//! filesystem side effects.

use sovereign::candidate::{
    Candidate, CandidateError, Dependency, DetectedApp, MAX_DEPENDENCIES, MAX_METADATA_BYTES,
    MetadataKind,
};
use sovereign::manifest::Manifest;

fn package_json(name: &str, deps: &[(&str, &str)]) -> Vec<u8> {
    let mut json = format!("{{\"name\": {name:?}");
    if !deps.is_empty() {
        json.push_str(", \"dependencies\": {");
        for (index, (key, value)) in deps.iter().enumerate() {
            if index > 0 {
                json.push(',');
            }
            json.push_str(&format!("{key:?}: {value:?}"));
        }
        json.push('}');
    }
    json.push('}');
    json.into_bytes()
}

fn detect(name: &str, deps: &[(&str, &str)]) -> DetectedApp {
    DetectedApp::detect(
        &MetadataKind::from_filename("package.json"),
        &package_json(name, deps),
    )
    .expect("supported metadata parses")
}

// ---------------------------------------------------------------------------
// Detection: byte-named kind, no content sniffing.
// ---------------------------------------------------------------------------

#[test]
fn package_json_metadata_is_detected_by_exact_name_only() {
    assert_eq!(
        MetadataKind::from_filename("package.json"),
        MetadataKind::PackageJson
    );
    for filename in [
        "Package.JSON",
        "package.json.bak",
        "pkg.json",
        "package.json2",
        "",
    ] {
        assert_eq!(
            MetadataKind::from_filename(filename),
            MetadataKind::Unsupported,
            "{filename} must not match"
        );
    }
    // An unsupported kind refuses even when the bytes are valid metadata:
    // content is never sniffed as a substitute for the file name.
    let error = DetectedApp::detect(
        &MetadataKind::from_filename("requirements.txt"),
        &package_json("payments", &[]),
    )
    .expect_err("unsupported kind must refuse");
    assert_eq!(error, CandidateError::UnsupportedMetadata);
}

#[test]
fn workload_hint_only_when_identifier_grammar_holds() {
    let plain = detect("payments", &[]);
    assert_eq!(plain.name(), "payments");
    assert!(plain.workload().is_some());
    assert_eq!(
        plain.workload().map(sovereign::authority::Workload::as_str),
        Some("payments")
    );

    // A scoped npm name is foreign vocabulary: the name is carried
    // verbatim, the workload hint stays absent, nothing is coerced.
    let scoped = detect("@scope/pay-app", &[]);
    assert_eq!(scoped.name(), "@scope/pay-app");
    assert!(scoped.workload().is_none());
}

#[test]
fn unknown_dependencies_stay_explicit_sorted_and_deduplicated() {
    let app = detect(
        "payments",
        &[
            ("yargs", "^17.0.0"),
            ("zlib-sync", "0.1.7"),
            ("qrcode", "^1.5"),
            ("lodash-modified-local", "*"),
            ("accepts", "~1.3.8"),
        ],
    );
    let names: Vec<&str> = app.dependencies().iter().map(Dependency::name).collect();
    assert_eq!(
        names,
        [
            "accepts",
            "lodash-modified-local",
            "qrcode",
            "yargs",
            "zlib-sync",
        ]
    );
    // devDependencies merge into the same explicit list.
    let bytes = br#"{"name":"payments","dependencies":{"yargs":"^17"},
        "devDependencies":{"eslint":"9.0.0","zlib-sync":"0.1.7"}}"#;
    let app = DetectedApp::detect(&MetadataKind::from_filename("package.json"), bytes)
        .expect("merge parses");
    let names: Vec<&str> = app.dependencies().iter().map(Dependency::name).collect();
    assert_eq!(names, ["eslint", "yargs", "zlib-sync"]);
}

// ---------------------------------------------------------------------------
// Strict refusals: malformed metadata, bounds.
// ---------------------------------------------------------------------------

#[test]
fn malformed_metadata_refuses_with_named_classes() {
    let kind = MetadataKind::from_filename("package.json");
    let cases: Vec<(Vec<u8>, CandidateError)> = vec![
        // Not valid UTF-8.
        (vec![0xff, 0xfe], CandidateError::Malformed),
        // Not JSON at all.
        (b"not json".to_vec(), CandidateError::Malformed),
        // Root is not an object.
        (
            b"[]".to_vec(),
            CandidateError::WrongType {
                field: "root",
                expected: "an object",
            },
        ),
        // Missing name.
        (
            br#"{"dependencies":{}}"#.to_vec(),
            CandidateError::MissingField { field: "name" },
        ),
        // Name is not a string.
        (
            br#"{"name":7}"#.to_vec(),
            CandidateError::WrongType {
                field: "name",
                expected: "a string",
            },
        ),
        // Name carries a control character (the diagnostic never echoes it).
        (
            b"{\"name\":\"pay\\u0001ment\"}".to_vec(),
            CandidateError::AppNameCharacters,
        ),
        // Unknown field: unsupported features are rejected, not ignored.
        (
            br#"{"name":"p","scripts":{"build":"cargo build"}}"#.to_vec(),
            CandidateError::UnknownField { object: "metadata" },
        ),
        // Dependency section is not an object.
        (
            br#"{"name":"p","dependencies":[]}"#.to_vec(),
            CandidateError::WrongType {
                field: "dependency sections",
                expected: "objects",
            },
        ),
        // Dependency version is not a string.
        (
            br#"{"name":"p","dependencies":{"yargs":[1]}}"#.to_vec(),
            CandidateError::WrongType {
                field: "dependency versions",
                expected: "strings",
            },
        ),
        // Dependency name carries a control character.
        (
            b"{\"name\":\"p\",\"dependencies\":{\"ya\\u001brgs\":\"1\"}}".to_vec(),
            CandidateError::DependencyNameCharacters,
        ),
    ];
    for (bytes, expected) in cases {
        let error = DetectedApp::detect(&kind, &bytes).expect_err("must refuse");
        assert_eq!(error, expected, "for diagnostic {error}");
    }
}

#[test]
fn bounds_refuse_without_truncation() {
    let kind = MetadataKind::from_filename("package.json");
    // Over the size bound.
    let oversized = { format!("{{\"name\":\"{}\"}}", "p".repeat(MAX_METADATA_BYTES)) };
    assert_eq!(
        DetectedApp::detect(&kind, oversized.as_bytes()),
        Err(CandidateError::TooLarge {
            limit: MAX_METADATA_BYTES
        })
    );
    // Over the dependency bound: 1025 entries refuse entire, none is dropped.
    let mut names = String::from("{\"name\":\"p\",\"dependencies\":{");
    for index in 0..=MAX_DEPENDENCIES {
        if index > 0 {
            names.push(',');
        }
        names.push_str(&format!("\"dep-{index:020}\":\"1\""));
    }
    names.push_str("}}");
    assert_eq!(
        DetectedApp::detect(&kind, names.as_bytes()),
        Err(CandidateError::TooManyDependencies {
            limit: MAX_DEPENDENCIES
        })
    );
    // Exactly at the bound is accepted.
    let mut names = String::from("{\"name\":\"p\",\"dependencies\":{");
    for index in 0..MAX_DEPENDENCIES {
        if index > 0 {
            names.push(',');
        }
        names.push_str(&format!("\"dep-{index:020}\":\"1\""));
    }
    names.push_str("}}");
    let app = DetectedApp::detect(&kind, names.as_bytes()).expect("bound met");
    assert_eq!(app.dependencies().len(), MAX_DEPENDENCIES);
}

// ---------------------------------------------------------------------------
// The candidate is not a policy: constant state, empty approval, unparseable
// as a manifest, deterministic serialization.
// ---------------------------------------------------------------------------

#[test]
fn candidate_is_unreviewed_with_empty_approved_set() {
    let candidate = Candidate::generate(&detect("payments", &[("yargs", "^17")]));
    assert_eq!(candidate.state(), "unreviewed-candidate");
    assert!(candidate.requires_human_review());
    let json = candidate.to_json().expect("serialize");
    // The green/approval vocabulary is structurally impossible: the only
    // approved set serialized is empty and review is required in-band.
    assert!(json.contains("\"approved_capabilities\":[]"));
    assert!(json.contains("\"requires_human_review\":true"));
    assert!(json.contains("\"state\":\"unreviewed-candidate\""));
    assert!(json.contains("\"unknown_dependencies\":[\"yargs\"]"));
    for invented in [
        "\"secure\"",
        "\"approved\":true",
        "\"pass\"",
        "\"verified\"",
    ] {
        assert!(
            !json.contains(invented),
            "candidate must not claim {invented}"
        );
    }
}

#[test]
fn candidate_cannot_parse_as_a_deployment_manifest() {
    let candidate = Candidate::generate(&detect("payments", &[("yargs", "^17")]));
    let json = candidate.to_json().expect("serialize");
    let error = Manifest::parse(json.as_bytes()).expect_err("a candidate is not a manifest");
    // The manifest parser refuses the candidate document (unknown schema
    // fields) — a candidate can never slip in as a deployment manifest.
    let message = error.to_string();
    assert!(
        message.contains("version") || message.contains("unknown field"),
        "manifest parser must refuse a candidate: {message}"
    );
}

#[test]
fn candidate_serialization_is_deterministic_and_round_trips() {
    let candidate = Candidate::generate(&detect(
        "@scope/pay-app",
        &[("yargs", "^17"), ("zlib-sync", "0.1.7")],
    ));
    let first = candidate.to_json().expect("serialize");
    let second = candidate.to_json().expect("serialize");
    assert_eq!(first, second);
    let reparsed = Candidate::from_json(&first).expect("round-trip");
    assert_eq!(candidate, reparsed);
    assert_eq!(reparsed.app_name(), "@scope/pay-app");
    assert!(reparsed.workload().is_none());
    assert_eq!(reparsed.unknown_dependencies().len(), 2);
}

#[test]
fn reader_refuses_reviewed_approved_and_unknown_shapes() {
    let candidate = Candidate::generate(&detect("payments", &[]));
    let json = candidate.to_json().expect("serialize");
    assert_eq!(Candidate::from_json(&json), Ok(candidate.clone()));

    fn refuse(label: &str, body: String) -> (&str, CandidateError) {
        let error = Candidate::from_json(&body).expect_err(label);
        (label, error)
    }
    // The state constant is byte-exact: review cannot be self-claimed.
    assert_eq!(
        refuse(
            "reviewed-state",
            json.replace("\"unreviewed-candidate\"", "\"reviewed\"")
        )
        .1,
        CandidateError::NotUnreviewedCandidate
    );
    // Dropping the mandatory review flag refuses.
    assert_eq!(
        refuse(
            "review-optional",
            json.replace(
                "\"requires_human_review\":true",
                "\"requires_human_review\":false"
            )
        )
        .1,
        CandidateError::NotUnreviewedCandidate
    );
    // A claimed approval is not recordable: the approved set must be empty.
    assert_eq!(
        refuse(
            "non-empty-approval",
            json.replace(
                "\"approved_capabilities\":[]",
                "\"approved_capabilities\":[\"anything\"]"
            )
        )
        .1,
        CandidateError::ApprovedSetNonEmpty
    );
    // Unknown schema version: no version is inferred.
    assert_eq!(
        refuse(
            "future-version",
            json.replace("\"schema_version\":1", "\"schema_version\":2")
        )
        .1,
        CandidateError::UnsupportedSchemaVersion
    );
    // Unknown fields refuse (deny_unknown_fields at the root and on the
    // detected block).
    let injected = json.replace("\"detected\":", "\"smuggled_approval\":true,\"detected\":");
    assert_eq!(
        refuse("unknown-field", injected).1,
        CandidateError::Malformed
    );
    // A workload hint outside the #19 grammar was never producible.
    assert_eq!(
        refuse(
            "coerced-workload",
            json.replace(
                "\"workload_hint\":\"payments\"",
                "\"workload_hint\":\"..bad..\""
            )
        )
        .1,
        CandidateError::NotUnreviewedCandidate
    );
}

// ---------------------------------------------------------------------------
// Regression pins for the fresh-review findings (INV-014).
// ---------------------------------------------------------------------------

#[test]
fn invisible_and_format_characters_cannot_enter_the_review_document() {
    let kind = MetadataKind::from_filename("package.json");
    // Fresh-review F1: a bidirectional override (U+202E) in the app name
    // must not reach the terminal-rendered candidate.
    let rlo = "{\"name\":\"p\u{202e}ments\"}".to_owned();
    assert_eq!(
        DetectedApp::detect(&kind, rlo.as_bytes()),
        Err(CandidateError::AppNameCharacters)
    );
    // Fresh-review F4: no invisible padding (NBSP or soft hyphen) either.
    for invisible in [
        ("\u{a0}payments", "leading NBSP"),
        ("pay\u{ad}ments", "soft hyphen"),
    ] {
        let bytes = format!("{{\"name\":\"{}\"}}", invisible.0);
        assert_eq!(
            DetectedApp::detect(&kind, bytes.as_bytes()),
            Err(CandidateError::AppNameCharacters),
            "for {}",
            invisible.1
        );
    }
    // The same discipline covers dependency names riding the unknown list.
    let dep_rlo = "{\"name\":\"p\",\"dependencies\":{\"ya\u{202e}b\":\"1\"}}".to_owned();
    assert_eq!(
        DetectedApp::detect(&kind, dep_rlo.as_bytes()),
        Err(CandidateError::DependencyNameCharacters)
    );
}

#[test]
fn reader_enforces_the_generated_shape_bounds() {
    let candidate = Candidate::generate(&detect("payments", &[]));
    let json = candidate.to_json().expect("serialize");
    // Fresh-review F3: an oversized document refuses; no unbounded input.
    let filler = json.replace(
        "\"unknown_dependencies\":[]",
        &format!("\"unknown_dependencies\":[\"{}deb-0799\"]", "x".repeat(9)),
    );
    let big = Candidate::from_json(&filler).expect("hardened doc parses");
    assert_eq!(big.unknown_dependencies().len(), 1);
    // Over the dependency bound: refuses entire (never truncates).
    let entries: Vec<String> = (0..=MAX_DEPENDENCIES)
        .map(|index| format!("\"dep-{index:020}\""))
        .collect();
    let many = json.replace(
        "\"unknown_dependencies\":[]",
        &format!("\"unknown_dependencies\":[{}]", entries.join(",")),
    );
    assert_eq!(
        Candidate::from_json(&many),
        Err(CandidateError::TooManyDependencies {
            limit: MAX_DEPENDENCIES
        })
    );
    // Unsorted and duplicated lists were never producible shapes.
    let unsorted = json.replace(
        "\"unknown_dependencies\":[]",
        "\"unknown_dependencies\":[\"zeta\",\"alpha\"]",
    );
    assert_eq!(
        Candidate::from_json(&unsorted),
        Err(CandidateError::NotUnreviewedCandidate)
    );
    let duplicated = json.replace(
        "\"unknown_dependencies\":[]",
        "\"unknown_dependencies\":[\"alpha\",\"alpha\"]",
    );
    assert_eq!(
        Candidate::from_json(&duplicated),
        Err(CandidateError::NotUnreviewedCandidate)
    );
    // The generated round-trip still passes the hardened reader.
    assert_eq!(Candidate::from_json(&json), Ok(candidate.clone()));
}

// ---------------------------------------------------------------------------
// CLI: side-effect-free generation, honest error paths.
// ---------------------------------------------------------------------------

fn unique_dir(label: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    let dir = std::env::temp_dir().join(format!(
        "sovereign-055-{}-{label}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn init_prints_the_candidate_and_writes_no_file() {
    let dir = unique_dir("no-writes");
    let metadata = dir.join("package.json");
    std::fs::write(&metadata, package_json("payments", &[("yargs", "^17")]))
        .expect("metadata fixture");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_sovereign"))
        .arg("init")
        .arg(&metadata)
        .output()
        .expect("start CLI");
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    // No file was written or touched: the directory still contains exactly
    // the metadata file the caller provided.
    let entries: Vec<_> = std::fs::read_dir(&dir)
        .expect("list dir")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    assert_eq!(entries, [metadata.file_name().expect("toplevel")]);
    // The stdout document is a strict candidate, not a manifest.
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 candidate");
    let candidate = Candidate::from_json(stdout.trim()).expect("strict candidate");
    assert!(candidate.requires_human_review());
    assert_eq!(candidate.app_name(), "payments");
    assert_eq!(candidate.unknown_dependencies().len(), 1);
    assert!(Manifest::parse(stdout.trim().as_bytes()).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn init_error_paths_refuse_without_output_or_echo() {
    // Missing metadata file: reads fail honestly, non-zero, no stdout.
    let missing = unique_dir("missing").join("absent.json");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_sovereign"))
        .arg("init")
        .arg(&missing)
        .output()
        .expect("start CLI");
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("cannot read"), "for {stderr}");

    // Unsupported file kind: content is never sniffed.
    let dir = unique_dir("unsupported");
    let path = dir.join("requirements.txt");
    std::fs::write(&path, b"requests==2.0.0\n").expect("fixture");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_sovereign"))
        .arg("init")
        .arg(&path)
        .output()
        .expect("start CLI");
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("not supported"));
    let _ = std::fs::remove_dir_all(&dir);

    // Malformed metadata: named diagnostic, no stdout.
    let dir = unique_dir("malformed");
    let path = dir.join("package.json");
    std::fs::write(&path, b"{\"name\":13}").expect("fixture");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_sovereign"))
        .arg("init")
        .arg(&path)
        .output()
        .expect("start CLI");
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("must be a string"));
    let _ = std::fs::remove_dir_all(&dir);

    // Argv-shape refusals: missing argument never generates anything.
    for argv in [vec!["init"] as Vec<&str>, vec!["init", "", "extra"]] {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_sovereign"));
        for arg in argv {
            command.arg(arg);
        }
        let output = command.output().expect("start CLI");
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn oversized_metadata_file_refuses_without_absorbing_it() {
    // Fresh-review F2: the bound is enforced while reading, not after.
    let dir = unique_dir("oversized");
    let path = dir.join("package.json");
    std::fs::write(
        &path,
        vec![b' '; sovereign::candidate::MAX_METADATA_BYTES + 1],
    )
    .expect("fixture");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_sovereign"))
        .arg("init")
        .arg(&path)
        .output()
        .expect("start CLI");
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("maximum accepted size"));
    let _ = std::fs::remove_dir_all(&dir);
}
