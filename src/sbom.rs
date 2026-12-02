#![forbid(unsafe_code)]
//! SBOM ingestion and artifact association with Syft/SPDX documents
//! (INV-007/014/015).
//!
//! Dependency inventory is useful only when its coverage and artifact
//! identity are clear. This module keeps both explicit:
//!
//! - **Artifact identity is exact.** A scan record binds the SBOM to a
//!   canonical `sha256:` digest (the `#50` `Digest` type), so an SBOM
//!   cannot be associated with a mutable reference, and presenting an
//!   SBOM for another digest refuses (INV-007).
//! - **Coverage is never over-claimed.** The record carries the scanner
//!   name and version verbatim, the package count, and a constant
//!   coverage label — `only-the-packages-the-scanner-emitted`. There is
//!   no complete-inventory boolean in this module at all: an incomplete
//!   scan is not represented as complete, it is simply never upgraded.
//! - **Structural incompleteness refuses.** A document with no creation
//!   info, no creator, or zero packages cannot become a scan record
//!   (`IncompleteScan`/`EmptyInventory`) — such a scan cannot count as
//!   complete inventory (INV-014).
//! - **Strict SPDX subset.** Only SPDX 2.3 JSON with the documented
//!   fields, every key unique (the shared `#19`/`#50` strictness class),
//!   bounded size and package count, `SPDXRef-` identifiers with the
//!   SPDX grammar, and SHA-256 checksums only.
//! - **INV-015:** nothing here references any provider; the scanner is
//!   an identity label, not an integration.

use std::error::Error;
use std::fmt;

use crate::oci::Digest;
use crate::strictjson::StrictParser;

pub const MAX_SBOM_BYTES: usize = 64 * 1024;
pub const MAX_PACKAGES: usize = 64;

const SPDX_VERSION: &str = "SPDX-2.3";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SbomError {
    UnsupportedSpdxVersion,
    UnknownField {
        object: &'static str,
    },
    Malformed,
    /// A JSON object carried the same key twice; the ambiguity refuses.
    DuplicateKey,
    TooLarge {
        limit: usize,
    },
    MissingField {
        object: &'static str,
        field: &'static str,
    },
    WrongType {
        field: &'static str,
        expected: &'static str,
    },
    TooManyPackages {
        limit: usize,
    },
    BadSpdxRef,
    BadChecksum,
    /// The document carries no creator or creation timestamp: the scan's
    /// provenance is unknowable and it cannot count as inventory.
    IncompleteScan,
    /// The scan found nothing: an empty result cannot count as inventory.
    EmptyInventory,
    /// The scan identity (tool name and version) is missing or invalid.
    ScannerIdentityRequired,
    /// The SBOM belongs to a different artifact than the one presented.
    DigestMismatch,
}

impl fmt::Display for SbomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSpdxVersion => {
                write!(f, "only SPDX 2.3 documents are supported")
            }
            Self::UnknownField { object } => write!(
                f,
                "{object} contains an unknown field; unsupported features are rejected, not ignored"
            ),
            Self::Malformed => write!(f, "input is not well-formed JSON"),
            Self::DuplicateKey => write!(
                f,
                "a JSON object carries a duplicate key; the ambiguity refuses"
            ),
            Self::TooLarge { limit } => {
                write!(f, "SBOM exceeds the maximum accepted size of {limit} bytes")
            }
            Self::MissingField { object, field } => {
                write!(f, "{object} is missing its {field} field")
            }
            Self::WrongType { field, expected } => {
                write!(f, "{field} must be {expected}")
            }
            Self::TooManyPackages { limit } => {
                write!(f, "SBOM exceeds the maximum of {limit} packages")
            }
            Self::BadSpdxRef => write!(f, "an SPDXRef identifier is malformed"),
            Self::BadChecksum => write!(f, "a package checksum is not a sha256 digest"),
            Self::IncompleteScan => write!(
                f,
                "the scan carries no provenance (creator/timestamp) and cannot count as inventory"
            ),
            Self::EmptyInventory => {
                write!(f, "the scan found nothing and cannot count as inventory")
            }
            Self::ScannerIdentityRequired => {
                write!(f, "the scanner identity (name and version) is required")
            }
            Self::DigestMismatch => {
                write!(f, "the SBOM belongs to a different artifact digest")
            }
        }
    }
}

impl Error for SbomError {}

/// One package entry of the parsed SBOM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Package {
    spdx_id: String,
    name: String,
    version: Option<String>,
    checksum: Option<String>,
}

impl Package {
    pub fn spdx_id(&self) -> &str {
        &self.spdx_id
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// The upstream version string, if the document carried one.
    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }

    /// The sha256 checksum value, if the document carried one.
    pub fn checksum(&self) -> Option<&str> {
        self.checksum.as_deref()
    }
}

/// The parsed SPDX 2.3 document (strict subset).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SbomDocument {
    document_name: String,
    created: String,
    creators: Vec<String>,
    packages: Vec<Package>,
}

impl SbomDocument {
    /// The document's declared name (an identifier, not a trust claim).
    pub fn name(&self) -> &str {
        &self.document_name
    }

    /// The creation timestamp, verbatim.
    pub fn created(&self) -> &str {
        &self.created
    }

    /// The creators, verbatim (tool and actor labels).
    pub fn creators(&self) -> &[String] {
        &self.creators
    }

    /// The packages, in document order.
    pub fn packages(&self) -> &[Package] {
        &self.packages
    }
}

fn spdx_ref(value: &str) -> Result<(), SbomError> {
    let rest = value
        .strip_prefix("SPDXRef-")
        .ok_or(SbomError::BadSpdxRef)?;
    let bytes = rest.as_bytes();
    let ok = !bytes.is_empty()
        && bytes.len() <= 128
        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(SbomError::BadSpdxRef)
    }
}

fn checksum_value(value: &str) -> Result<(), SbomError> {
    let bytes = value.as_bytes();
    let ok = bytes.len() == 64
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'));
    if ok {
        Ok(())
    } else {
        Err(SbomError::BadChecksum)
    }
}

fn bounded(value: &str, limit: usize) -> Result<(), SbomError> {
    if value.is_empty() || value.len() > limit {
        return Err(SbomError::WrongType {
            field: "a string field",
            expected: "a bounded non-empty string",
        });
    }
    Ok(())
}

/// Parse one SPDX 2.3 JSON SBOM within bounds and against the strict
/// subset (every key unique, unknown fields refused, bounded counts).
pub fn parse_sbom(input: &[u8]) -> Result<SbomDocument, SbomError> {
    if input.len() > MAX_SBOM_BYTES {
        return Err(SbomError::TooLarge {
            limit: MAX_SBOM_BYTES,
        });
    }
    let text = std::str::from_utf8(input).map_err(|_| SbomError::Malformed)?;
    let parse = |error: crate::strictjson::StrictError| match error {
        crate::strictjson::StrictError::Malformed => SbomError::Malformed,
        crate::strictjson::StrictError::DuplicateKey => SbomError::DuplicateKey,
    };
    let root = StrictParser::new(text.as_bytes())
        .parse_document()
        .map_err(parse)?;
    let root = root.object().ok_or(SbomError::Malformed)?;
    for (key, _) in root {
        if !matches!(
            key.as_str(),
            "spdxVersion" | "SPDXID" | "name" | "creationInfo" | "packages"
        ) {
            return Err(SbomError::UnknownField { object: "sbom" });
        }
    }
    let version = root
        .iter()
        .find(|(key, _)| key == "spdxVersion")
        .and_then(|(_, value)| value.string())
        .ok_or(SbomError::MissingField {
            object: "sbom",
            field: "spdxVersion",
        })?;
    if version != SPDX_VERSION {
        return Err(SbomError::UnsupportedSpdxVersion);
    }
    let spdx_id = root
        .iter()
        .find(|(key, _)| key == "SPDXID")
        .and_then(|(_, value)| value.string())
        .ok_or(SbomError::MissingField {
            object: "sbom",
            field: "SPDXID",
        })?;
    spdx_ref(spdx_id)?;
    let document_name = root
        .iter()
        .find(|(key, _)| key == "name")
        .and_then(|(_, value)| value.string())
        .ok_or(SbomError::MissingField {
            object: "sbom",
            field: "name",
        })?;
    bounded(document_name, 256)?;
    let creation = root
        .iter()
        .find(|(key, _)| key == "creationInfo")
        .and_then(|(_, value)| value.object())
        .ok_or(SbomError::MissingField {
            object: "sbom",
            field: "creationInfo",
        })?;
    for (key, _) in creation {
        if !matches!(key.as_str(), "created" | "creators") {
            return Err(SbomError::UnknownField {
                object: "creationInfo",
            });
        }
    }
    let created = creation
        .iter()
        .find(|(key, _)| key == "created")
        .and_then(|(_, value)| value.string())
        .ok_or(SbomError::MissingField {
            object: "creationInfo",
            field: "created",
        })?;
    bounded(created, 64)?;
    let creators: Vec<String> = creation
        .iter()
        .find(|(key, _)| key == "creators")
        .and_then(|(_, value)| value.array())
        .ok_or(SbomError::MissingField {
            object: "creationInfo",
            field: "creators",
        })?
        .iter()
        .map(|value| {
            let creator = value.string().ok_or(SbomError::WrongType {
                field: "creationInfo.creators",
                expected: "an array of strings",
            })?;
            bounded(creator, 128)?;
            Ok(creator.to_owned())
        })
        .collect::<Result<Vec<_>, SbomError>>()?;
    if creators.is_empty() {
        return Err(SbomError::IncompleteScan);
    }
    let packages_value = root
        .iter()
        .find(|(key, _)| key == "packages")
        .and_then(|(_, value)| value.array())
        .ok_or(SbomError::MissingField {
            object: "sbom",
            field: "packages",
        })?;
    if packages_value.len() > MAX_PACKAGES {
        return Err(SbomError::TooManyPackages {
            limit: MAX_PACKAGES,
        });
    }
    let mut packages: Vec<Package> = Vec::new();
    for package in packages_value {
        let object = package.object().ok_or(SbomError::Malformed)?;
        for (key, _) in object {
            if !matches!(
                key.as_str(),
                "name" | "SPDXID" | "versionInfo" | "downloadLocation" | "checksums"
            ) {
                return Err(SbomError::UnknownField { object: "package" });
            }
        }
        let name = object
            .iter()
            .find(|(key, _)| key == "name")
            .and_then(|(_, value)| value.string())
            .ok_or(SbomError::MissingField {
                object: "package",
                field: "name",
            })?;
        bounded(name, 256)?;
        let spdx_id = object
            .iter()
            .find(|(key, _)| key == "SPDXID")
            .and_then(|(_, value)| value.string())
            .ok_or(SbomError::MissingField {
                object: "package",
                field: "SPDXID",
            })?;
        spdx_ref(spdx_id)?;
        // Bounds-only read: the location is carried by the document,
        // never followed, and bounded so it cannot become a hidden
        // channel inside the size budget.
        if let Some(location) = object
            .iter()
            .find(|(key, _)| key == "downloadLocation")
            .and_then(|(_, value)| value.string())
        {
            bounded(location, 256)?;
        }
        let version = object
            .iter()
            .find(|(key, _)| key == "versionInfo")
            .and_then(|(_, value)| value.string())
            .map(|value| {
                bounded(value, 128)?;
                Ok(value.to_owned())
            })
            .transpose()?;
        // Every checksum entry must be a SHA256 digest; other algorithms
        // refuse rather than being silently ignored (unsupported features
        // are rejected, not ignored).
        let mut checksum: Option<String> = None;
        if let Some(checksums) = object
            .iter()
            .find(|(key, _)| key == "checksums")
            .and_then(|(_, value)| value.array())
        {
            for entry in checksums {
                if entry.object().is_none() {
                    return Err(SbomError::BadChecksum);
                }
                if let Some(keys) = entry.object() {
                    for (key, _) in keys {
                        if !matches!(key.as_str(), "algorithm" | "checksumValue") {
                            return Err(SbomError::UnknownField { object: "checksum" });
                        }
                    }
                }
                let algorithm = entry
                    .field("algorithm")
                    .and_then(|value| value.string())
                    .ok_or(SbomError::BadChecksum)?;
                if algorithm != "SHA256" {
                    return Err(SbomError::BadChecksum);
                }
                let value = entry
                    .field("checksumValue")
                    .and_then(|value| value.string())
                    .ok_or(SbomError::BadChecksum)?;
                checksum_value(value)?;
                if checksum.is_none() {
                    checksum = Some(value.to_owned());
                }
            }
        }
        packages.push(Package {
            spdx_id: spdx_id.to_owned(),
            name: name.to_owned(),
            version,
            checksum,
        });
    }
    Ok(SbomDocument {
        document_name: document_name.to_owned(),
        created: created.to_owned(),
        creators,
        packages,
    })
}

/// The scanner identity: a tool label recorded verbatim on the scan
/// record. Private fields; no anonymous scanner can exist:
/// ```compile_fail
/// use sovereign::sbom::Scanner;
/// fn anonymous() {
///     let scanner = Scanner {
///         name: String::new(),
///         version: String::new(),
///     };
///     let _ = scanner;
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scanner {
    name: String,
    version: String,
}

impl Scanner {
    pub fn new(name: impl AsRef<str>, version: impl AsRef<str>) -> Result<Self, SbomError> {
        let name = name.as_ref();
        let version = version.as_ref();
        let ok = |value: &str| {
            !value.is_empty()
                && value.len() <= 64
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
        };
        if ok(name) && ok(version) {
            Ok(Self {
                name: name.to_owned(),
                version: version.to_owned(),
            })
        } else {
            Err(SbomError::ScannerIdentityRequired)
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn version(&self) -> &str {
        &self.version
    }
}

/// The recorded association: an SBOM document, its scanning tool, and
/// the EXACT artifact digest it inventories. Fields are private; the
/// record is constructed only through `ScanRecord::record`:
/// ```compile_fail
/// use sovereign::sbom::ScanRecord;
/// fn fabricated() {
///     let record = ScanRecord {
///         artifact: unimplemented!(),
///         scanner: unimplemented!(),
///         package_count: 7,
///     };
///     let _ = record;
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanRecord {
    artifact: Digest,
    scanner: Scanner,
    package_count: usize,
}

impl ScanRecord {
    /// Associate a parsed SBOM with the exact artifact digest it
    /// inventories. A scan with no packages or no provenance never
    /// reaches this path (the document parser refused it); the record's
    /// coverage is always the scanner-emitted set — nothing here claims
    /// a complete inventory (INV-014).
    pub fn record(
        sbom: &SbomDocument,
        scanned: &Digest,
        published: &Digest,
        scanner: &Scanner,
    ) -> Result<Self, SbomError> {
        if sbom.packages().is_empty() {
            return Err(SbomError::EmptyInventory);
        }
        if sbom.creators().is_empty() || sbom.created().is_empty() {
            return Err(SbomError::IncompleteScan);
        }
        // The unmatched-digest gate: the digest the scan actually ran
        // against and the digest the record is published under must be
        // the exact same content identity - any mismatch refuses, so an
        // unmatched digest can NEVER count as inventory.
        if scanned != published {
            return Err(SbomError::DigestMismatch);
        }
        Ok(Self {
            artifact: published.clone(),
            scanner: scanner.clone(),
            package_count: sbom.packages().len(),
        })
    }

    /// The exact artifact digest this SBOM inventories.
    pub fn artifact(&self) -> &Digest {
        &self.artifact
    }

    /// The scanner identity recorded verbatim.
    pub fn scanner(&self) -> &Scanner {
        &self.scanner
    }

    /// The number of packages the scanner emitted.
    pub fn package_count(&self) -> usize {
        self.package_count
    }

    /// The constant coverage label. There is no complete-inventory
    /// state in this module: coverage is exactly what the scanner
    /// emitted, never more (INV-014).
    pub fn coverage(&self) -> &'static str {
        "only-the-packages-the-scanner-emitted"
    }
}
