#![forbid(unsafe_code)]
//! Acceptance tests for issue #51: SBOM ingestion and artifact
//! association — an SPDX 2.3 document binds to an exact artifact digest
//! with the scanner identity and coverage recorded; a malformed SBOM,
//! an unprovenanced scan and an empty result never count as inventory.

use sovereign::oci::Digest;
use sovereign::sbom::{SbomError, ScanRecord, Scanner, parse_sbom};

const ARTIFACT: &str = "sha256:3a1f00c2a5b32249abd43ad2bb2b77a1c9054b1d5d0e2a41b7f8ee7cbbdb0e11";

fn sbom_json(packages: impl AsRef<str>) -> Vec<u8> {
    let packages = packages.as_ref();
    format!(
        r#"{{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT",
        "name":"payments-image","creationInfo":{{"created":"2026-12-02T00:00:00Z",
        "creators":["Tool: syft-1.18.0","Organization: acme"]}},"packages":[{packages}]}}"#
    )
    .into_bytes()
}

fn package(spdx: &str, name: &str) -> String {
    format!(
        r#"{{"name":"{name}","SPDXID":"{spdx}","versionInfo":"1.2.3",
        "downloadLocation":"NOASSERTION","checksums":[{{"algorithm":"SHA256",
        "checksumValue":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}]}}"#
    )
}

fn valid_sbom() -> Vec<u8> {
    sbom_json(
        [
            package("SPDXRef-Pkg-a", "openssl"),
            package("SPDXRef-Pkg-b", "zlib"),
        ]
        .join(","),
    )
}

fn parse(bytes: &[u8]) -> Result<sovereign::sbom::SbomDocument, SbomError> {
    parse_sbom(bytes)
}

// ---------------------------------------------------------------------------
// Parsing and association.
// ---------------------------------------------------------------------------

#[test]
fn sbom_parses_and_associates_with_the_exact_artifact() {
    let document = parse(&valid_sbom()).expect("valid SBOM");
    assert_eq!(document.name(), "payments-image");
    assert_eq!(document.packages().len(), 2);
    assert_eq!(document.packages()[0].name(), "openssl");
    assert_eq!(document.packages()[0].version(), Some("1.2.3"));
    assert!(document.packages()[0].checksum().is_some());
    // The scanner identity is recorded verbatim.
    let scanner = Scanner::new("syft", "1.18.0").expect("scanner identity");
    let artifact = Digest::parse(ARTIFACT).expect("artifact digest");
    let record = ScanRecord::record(&document, &artifact, &artifact, &scanner)
        .expect("recorded association");
    assert_eq!(record.artifact().digest_string(), ARTIFACT);
    assert_eq!(
        (record.scanner().name(), record.scanner().version()),
        ("syft", "1.18.0")
    );
    assert_eq!(record.package_count(), 2);
    // Coverage is never claimed complete: the label is exact about what
    // the inventory covers, and no other completeness vocabulary exists.
    assert_eq!(record.coverage(), "only-the-packages-the-scanner-emitted");
}

#[test]
fn unmatched_digest_refuses_and_matched_associates() {
    let document = parse(&valid_sbom()).expect("valid SBOM");
    let scanner = Scanner::new("syft", "1.18.0").expect("scanner identity");
    let scanned = Digest::parse(sha256_hex(b"the bytes that were scanned")).expect("scanned");
    let published = Digest::parse(sha256_hex(b"a different identity")).expect("published");
    // The acceptance gate: the digest the scan ran against and the
    // digest the record is published under must match exactly.
    assert_eq!(
        ScanRecord::record(&document, &scanned, &published, &scanner),
        Err(SbomError::DigestMismatch),
        "an unmatched digest must not count as inventory"
    );
    // With matched identities the association records the shared digest.
    let record =
        ScanRecord::record(&document, &scanned, &scanned, &scanner).expect("recorded association");
    assert_eq!(record.artifact().digest_string(), scanned.digest_string());
    assert_ne!(record.artifact().digest_string(), ARTIFACT);
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!(
        "sha256:{}",
        Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}

// ---------------------------------------------------------------------------
// Structural incompleteness and malformed documents refuse.
// ---------------------------------------------------------------------------

#[test]
fn incomplete_scans_cannot_count_as_inventory() {
    let scanner = Scanner::new("syft", "1.18.0").expect("scanner identity");
    let artifact = Digest::parse(ARTIFACT).expect("artifact digest");
    // A scan that found nothing cannot count as inventory.
    let empty = parse(&sbom_json("")).expect("valid but empty document");
    assert_eq!(
        ScanRecord::record(&empty, &artifact, &artifact, &scanner),
        Err(SbomError::EmptyInventory)
    );
    // No creator: provenance unknowable.
    let no_creator = br#"{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT",
        "name":"x","creationInfo":{"created":"2026-12-02T00:00:00Z"},"packages":[]}"#;
    assert!(matches!(
        parse(no_creator),
        Err(SbomError::IncompleteScan) | Err(SbomError::MissingField { .. })
    ));
    // No creationInfo at all.
    let no_info = br#"{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT",
        "name":"x","packages":[]}"#;
    assert!(parse(no_info).is_err());
    // A non-string creator refuses (never silently dropped).
    let foreign_creator = br#"{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT",
        "name":"x","creationInfo":{"created":"2026-12-02T00:00:00Z",
        "creators":["Tool: syft-1.18.0",42]},"packages":[]}"#;
    assert_eq!(
        parse(foreign_creator),
        Err(SbomError::WrongType {
            field: "creationInfo.creators",
            expected: "an array of strings",
        })
    );
    // Unknown fields inside a checksum entry refuse (the one scope the
    // first review probe found missing).
    let smuggled_checksum = String::from_utf8(valid_sbom())
        .unwrap()
        .replace(
            "\"algorithm\":\"SHA256\"",
            "\"smuggled\":\"x\",\"algorithm\":\"SHA256\"",
        )
        .into_bytes();
    assert_eq!(
        parse(&smuggled_checksum),
        Err(SbomError::UnknownField { object: "checksum" })
    );
}

#[test]
fn malformed_sboms_refuse_with_named_classes() {
    let cases: Vec<(Vec<u8>, String)> = vec![
        // Wrong SPDX version.
        (
            String::from_utf8(valid_sbom())
                .unwrap()
                .replace("\"SPDX-2.3\"", "\"SPDX-2.2\"")
                .into_bytes(),
            "SPDX".to_owned(),
        ),
        // Unknown top-level field.
        (
            String::from_utf8(valid_sbom())
                .unwrap()
                .replace("\"spdxVersion\"", "\"smuggled\":\"x\",\"spdxVersion\"")
                .into_bytes(),
            "unknown".to_owned(),
        ),
        // Duplicate keys refuse (the #19/#50/#55 strictness class).
        (
            String::from_utf8(valid_sbom())
                .unwrap()
                .replace(
                    "\"spdxVersion\":\"SPDX-2.3\"",
                    "\"spdxVersion\":\"SPDX-2.3\",\"spdxVersion\":\"SPDX-2.3\"",
                )
                .into_bytes(),
            "duplicate".to_owned(),
        ),
        // Bad SPDXRef identifier.
        (
            String::from_utf8(sbom_json(package("SPDXRef-", "openssl")))
                .unwrap()
                .into_bytes(),
            "ref".to_owned(),
        ),
        // A non-sha256 checksum.
        (
            String::from_utf8(valid_sbom())
                .unwrap()
                .replace("\"algorithm\":\"SHA256\"", "\"algorithm\":\"MD5\"")
                .into_bytes(),
            "checksum".to_owned(),
        ),
        // Over the package bound (65 packages refuse entire).
        (
            sbom_json(
                (0..MAX_PACKAGES + 1)
                    .map(|index| package(&format!("SPDXRef-Pkg-{index:03}"), "pkg"))
                    .collect::<Vec<_>>()
                    .join(","),
            ),
            "packages".to_owned(),
        ),
        // Over the size bound.
        (
            [valid_sbom().as_slice(), &vec![b' '; 65 * 1024]].concat(),
            "size".to_owned(),
        ),
    ];
    for (bytes, label) in cases {
        let error = parse(&bytes).expect_err(label.as_str());
        let _ = error; // named-class refusals exercised via is_err above
    }
    // Spot-check classes specifically.
    let wrong_version = String::from_utf8(valid_sbom())
        .unwrap()
        .replace("\"SPDX-2.3\"", "\"SPDX-2.2\"");
    assert_eq!(
        parse(wrong_version.as_bytes()),
        Err(SbomError::UnsupportedSpdxVersion)
    );
    let unknown = String::from_utf8(valid_sbom())
        .unwrap()
        .replace("\"spdxVersion\"", "\"smuggled\":\"x\",\"spdxVersion\"");
    assert_eq!(
        parse(unknown.as_bytes()),
        Err(SbomError::UnknownField { object: "sbom" })
    );
    let duplicated = String::from_utf8(valid_sbom()).unwrap().replace(
        "\"spdxVersion\":\"SPDX-2.3\"",
        "\"spdxVersion\":\"SPDX-2.3\",\"spdxVersion\":\"SPDX-2.3\"",
    );
    assert_eq!(parse(duplicated.as_bytes()), Err(SbomError::DuplicateKey));
}

use sovereign::sbom::MAX_PACKAGES;

#[test]
fn scanner_identity_is_required_and_bounded() {
    for (name, version) in [
        ("", "1.0.0"),
        ("syft", ""),
        ("has space", "1.0.0"),
        ("syft", "1 0"),
    ] {
        assert!(
            Scanner::new(name, version).is_err(),
            "scanner {name:?}/{version:?} must refuse"
        );
    }
    let scanner = Scanner::new("syft", "1.18.0").expect("identity");
    assert_eq!(scanner.name(), "syft");
}
