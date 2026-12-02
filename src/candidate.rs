#![forbid(unsafe_code)]
//! Reviewable policy-candidate generation from detected app metadata.
//!
//! `sovereign init` reduces setup work by detecting supported app metadata
//! and proposing a **reviewable candidate** — never an approved policy:
//!
//! - **One supported metadata format, byte-named.** `package.json` exactly.
//!   Any other filename is refused as unsupported; the format is never
//!   guessed from content.
//! - **Strict minimal metadata schema.** Exactly `name`,
//!   `dependencies` and `devDependencies` are accepted; anything else
//!   refuses. All bounds are enforced before work and inputs are never
//!   truncated.
//! - **Unknown dependencies stay explicit.** Every detected dependency is
//!   carried verbatim in the candidate's explicit unknown list; version
//!   strings are read but never authority-bearing, and no dependency
//!   implies a capability.
//! - **The workload hint is not coerced.** The app name becomes a workload
//!   only when it satisfies the `#19` identifier grammar; otherwise the
//!   candidate carries `"workload_hint": null` and the name stays verbatim
//!   — an unknown stays unknown (INV-014).
//! - **A candidate is not a policy.** Serialized state is the constant
//!   `"unreviewed-candidate"`, `requires_human_review` is true, and
//!   `approved_capabilities` is structurally required to be empty: the
//!   writer never emits a non-empty set and the reader refuses one. The
//!   document contains only fields the manifest parser rejects, so a
//!   candidate can never slip in as a deployment manifest.
//! - **No filesystem I/O exists in this module:** the caller decides what
//!   happens with the emitted bytes, and the CLI routes them to stdout —
//!   overwriting a user policy is impossible by construction
//!   (INV-001/005). INV-015: nothing here references any provider.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

use serde::Deserialize;
use serde::Serialize;

use crate::authority::Workload;

/// Maximum accepted metadata size in bytes.
pub const MAX_METADATA_BYTES: usize = 64 * 1024;
/// Maximum accepted dependencies in one metadata document, combined over
/// `dependencies` and `devDependencies`.
pub const MAX_DEPENDENCIES: usize = 1024;
/// Maximum accepted bytes in a dependency name.
const MAX_DEPENDENCY_NAME_BYTES: usize = 256;
/// Maximum accepted bytes in an app name.
const MAX_APP_NAME_BYTES: usize = 256;
/// Maximum accepted size of a candidate document read back by
/// [`Candidate::from_json`]; the generated shape is far smaller, so the
/// bound only exists to keep a reader from absorbing unbounded input.
pub const MAX_CANDIDATE_BYTES: usize = 512 * 1024;

/// The only candidate state this module can produce or accept.
const UNREVIEWED_STATE: &str = "unreviewed-candidate";
/// The only supported schema version of the candidate document.
const SUPPORTED_SCHEMA_VERSION: u64 = 1;

/// Invalid input is refused, never repaired, defaulted or silently
/// discarded. Diagnostics name the schema object or field; they never echo
/// input values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CandidateError {
    /// The metadata file kind is not supported; content is never sniffed
    /// as a substitute.
    UnsupportedMetadata,
    TooLarge {
        limit: usize,
    },
    TooManyDependencies {
        limit: usize,
    },
    Malformed,
    MissingField {
        field: &'static str,
    },
    WrongType {
        field: &'static str,
        expected: &'static str,
    },
    UnknownField {
        object: &'static str,
    },
    AppNameCharacters,
    DependencyNameCharacters,
    /// The candidate document is not an unreviewed candidate carrying
    /// mandatory human review (or carries an unproduced shape).
    NotUnreviewedCandidate,
    /// The candidate document carries a non-empty approved set; approval
    /// is structurally impossible in this module.
    ApprovedSetNonEmpty,
    /// The candidate document's schema version is not supported; no
    /// version is inferred.
    UnsupportedSchemaVersion,
}

impl fmt::Display for CandidateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedMetadata => write!(
                f,
                "metadata file kind is not supported; content is never sniffed as a substitute"
            ),
            Self::TooLarge { limit } => write!(
                f,
                "metadata exceeds the maximum accepted size of {limit} bytes"
            ),
            Self::TooManyDependencies { limit } => {
                write!(f, "metadata exceeds the maximum of {limit} dependencies")
            }
            Self::Malformed => write!(f, "input is not well-formed JSON"),
            Self::MissingField { field } => {
                write!(f, "metadata root is missing its {field} field")
            }
            Self::WrongType { field, expected } => {
                write!(f, "metadata {field} must be {expected}")
            }
            Self::UnknownField { object } => write!(
                f,
                "{object} contains an unknown field; unsupported features are rejected, not ignored"
            ),
            Self::AppNameCharacters => write!(
                f,
                "metadata name must be bounded printable ASCII without padding"
            ),
            Self::DependencyNameCharacters => write!(
                f,
                "a dependency name must be bounded printable ASCII without padding; such names are refused"
            ),
            Self::NotUnreviewedCandidate => write!(
                f,
                "candidate documents are produced, carried and accepted only as unreviewed candidates with mandatory human review"
            ),
            Self::ApprovedSetNonEmpty => write!(
                f,
                "candidate approval is not recordable in this module; the approved set must be empty"
            ),
            Self::UnsupportedSchemaVersion => write!(
                f,
                "candidate schema version is not supported by this module; no version is inferred"
            ),
        }
    }
}

impl Error for CandidateError {}

/// The detected kind of app metadata. Detection is by exact file name
/// only; no content sniffing, extension match or case folding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MetadataKind {
    PackageJson,
    Unsupported,
}

impl MetadataKind {
    pub fn from_filename(filename: &str) -> Self {
        if filename == "package.json" {
            Self::PackageJson
        } else {
            Self::Unsupported
        }
    }

    /// The constant label used in candidate documents.
    pub fn label(&self) -> &'static str {
        match self {
            Self::PackageJson => "package-json",
            Self::Unsupported => "unsupported",
        }
    }
}

/// One detected dependency: foreign data carried verbatim, bounded, and
/// never authority-bearing. Names outside bounded printable ASCII —
/// control characters, format/bidi characters, padding, over the byte
/// bound — are refused, never repaired: what lands in the reviewable
/// document must render exactly as it was declared.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Dependency {
    name: String,
}

impl Dependency {
    fn new(value: &str) -> Result<Self, CandidateError> {
        if !printable_ascii(value)
            || value.len() > MAX_DEPENDENCY_NAME_BYTES
            || value.starts_with(' ')
            || value.ends_with(' ')
        {
            return Err(CandidateError::DependencyNameCharacters);
        }
        Ok(Self {
            name: value.to_owned(),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }
}

/// An application detected from supported metadata: the verbatim app name,
/// an optional validated workload hint, and the explicit dependency list.
/// Detection alone grants no authority and implies no capability.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetectedApp {
    name: String,
    workload_hint: Option<Workload>,
    dependencies: Vec<Dependency>,
}

impl DetectedApp {
    /// Detect an app from metadata of the given kind. Unsupported kinds
    /// refuse; supported kinds are parsed within bounds, never truncated.
    pub fn detect(kind: &MetadataKind, bytes: &[u8]) -> Result<Self, CandidateError> {
        if *kind != MetadataKind::PackageJson {
            return Err(CandidateError::UnsupportedMetadata);
        }
        if bytes.len() > MAX_METADATA_BYTES {
            return Err(CandidateError::TooLarge {
                limit: MAX_METADATA_BYTES,
            });
        }
        let text = std::str::from_utf8(bytes).map_err(|_| CandidateError::Malformed)?;
        let value: serde_json::Value =
            serde_json::from_str(text).map_err(|_| CandidateError::Malformed)?;
        let root = match value {
            serde_json::Value::Object(map) => map,
            _ => {
                return Err(CandidateError::WrongType {
                    field: "root",
                    expected: "an object",
                });
            }
        };
        for key in root.keys() {
            if key != "name" && key != "dependencies" && key != "devDependencies" {
                return Err(CandidateError::UnknownField { object: "metadata" });
            }
        }
        let name_value = root
            .get("name")
            .ok_or(CandidateError::MissingField { field: "name" })?;
        let name = match name_value {
            serde_json::Value::String(name) => bounded_name(name)?,
            _ => {
                return Err(CandidateError::WrongType {
                    field: "name",
                    expected: "a string",
                });
            }
        };
        // The app name becomes a workload hint only when it already meets
        // the #19 identifier grammar; nothing is coerced or derived.
        let workload_hint = Workload::new(&name).ok();
        // Note (strictness asymmetry, recorded deliberately): serde_json's
        // object map collapses duplicate JSON keys last-wins (as every
        // JSON reference implementation does), so `{"name":"a",
        // "name":"b"}` carries "b" without a diagnostic here, unlike the
        // `#19` manifest parser's DuplicateKey refusal. Every unique
        // dependency still lands in the explicit unknown list; nothing is
        // dropped or invented.
        let mut names: BTreeSet<String> = BTreeSet::new();
        for field in ["dependencies", "devDependencies"] {
            let section = match root.get(field) {
                Some(serde_json::Value::Object(section)) => section,
                Some(_) => {
                    return Err(CandidateError::WrongType {
                        field: "dependency sections",
                        expected: "objects",
                    });
                }
                None => continue,
            };
            for (key, value) in section {
                // Version strings are read (and required to be present as
                // strings, so the shape matches the metadata) but never
                // carried: they are not authority-bearing.
                if !matches!(value, serde_json::Value::String(_)) {
                    return Err(CandidateError::WrongType {
                        field: "dependency versions",
                        expected: "strings",
                    });
                }
                if names.insert(key.clone()) && names.len() > MAX_DEPENDENCIES {
                    return Err(CandidateError::TooManyDependencies {
                        limit: MAX_DEPENDENCIES,
                    });
                }
            }
        }
        let dependencies = names
            .iter()
            .map(|name| Dependency::new(name))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            name,
            workload_hint,
            dependencies,
        })
    }

    /// The verbatim detected app name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The validated workload hint, present only when the app name meets
    /// the `#19` identifier grammar. Never a coerced or derived identity.
    pub fn workload(&self) -> Option<&Workload> {
        self.workload_hint.as_ref()
    }

    /// The explicit dependency list, sorted deterministically.
    pub fn dependencies(&self) -> &[Dependency] {
        &self.dependencies
    }
}

/// Names rendered into the reviewable document accept only printable
/// ASCII, so no control, format (Cf/bidi — e.g. U+202E) or invisible
/// padding character can scramble what the human reviewer sees.
fn printable_ascii(value: &str) -> bool {
    value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

fn bounded_name(value: &str) -> Result<String, CandidateError> {
    if value.is_empty()
        || value.len() > MAX_APP_NAME_BYTES
        || !printable_ascii(value)
        || value.starts_with(' ')
        || value.ends_with(' ')
    {
        return Err(CandidateError::AppNameCharacters);
    }
    Ok(value.to_owned())
}

/// The wire form of a candidate document. `deny_unknown_fields` rejects
/// unknown keys; re-validation in [`Candidate::from_json`] enforces the
/// version, state, review and empty-approval invariants.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CandidateDocument {
    schema_version: u64,
    state: String,
    requires_human_review: bool,
    detected: DetectedDocument,
    workload_hint: Option<String>,
    unknown_dependencies: Vec<String>,
    approved_capabilities: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DetectedDocument {
    metadata_kind: String,
    name: String,
}

/// The reviewable candidate. Fields are private; the only constructions
/// are generation and strict reading, both pinned to the unreviewed
/// state — a candidate claiming its own review cannot exist:
/// ```compile_fail
/// use sovereign::candidate::Candidate;
/// fn review_on_its_own() {
///     let candidate = Candidate {
///         state: "reviewed".to_owned(),
///     };
///     let _ = candidate;
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    metadata_kind: &'static str,
    app_name: String,
    workload_hint: Option<Workload>,
    unknown_dependencies: Vec<Dependency>,
}

impl Candidate {
    /// Generate the unreviewed candidate for a detected app. Generation
    /// grants nothing: the only approved set this module can represent is
    /// empty, human review is mandatory, and no capability is inferred.
    pub fn generate(app: &DetectedApp) -> Self {
        Self {
            metadata_kind: MetadataKind::PackageJson.label(),
            app_name: app.name.clone(),
            workload_hint: app.workload_hint.clone(),
            unknown_dependencies: app.dependencies.clone(),
        }
    }

    /// Serialize the candidate deterministically. The document refuses to
    /// parse as a deployment manifest by construction (its fields are
    /// manifest-unknown; none of the manifest fields appear).
    pub fn to_json(&self) -> Result<String, CandidateError> {
        let document = CandidateDocument {
            schema_version: SUPPORTED_SCHEMA_VERSION,
            state: UNREVIEWED_STATE.to_owned(),
            requires_human_review: true,
            detected: DetectedDocument {
                metadata_kind: self.metadata_kind.to_owned(),
                name: self.app_name.clone(),
            },
            workload_hint: self
                .workload_hint
                .as_ref()
                .map(|workload| workload.as_str().to_owned()),
            unknown_dependencies: self
                .unknown_dependencies
                .iter()
                .map(|dependency| dependency.name.clone())
                .collect(),
            approved_capabilities: Vec::new(),
        };
        serde_json::to_string(&document).map_err(|_| CandidateError::Malformed)
    }

    /// Read a candidate document back. Only the shape this module
    /// produces is acceptable: schema version 1, the exact unreviewed
    /// state, mandatory human review, a `package-json` detection record,
    /// the empty approved set, and an unknown-dependency list within the
    /// generation bounds (sorted, deduplicated, printable-ASCII) — any
    /// deviation refuses.
    pub fn from_json(input: &str) -> Result<Self, CandidateError> {
        if input.len() > MAX_CANDIDATE_BYTES {
            return Err(CandidateError::TooLarge {
                limit: MAX_CANDIDATE_BYTES,
            });
        }
        let document: CandidateDocument =
            serde_json::from_str(input).map_err(|_| CandidateError::Malformed)?;
        if document.schema_version != SUPPORTED_SCHEMA_VERSION {
            return Err(CandidateError::UnsupportedSchemaVersion);
        }
        if document.state != UNREVIEWED_STATE || !document.requires_human_review {
            return Err(CandidateError::NotUnreviewedCandidate);
        }
        if document.detected.metadata_kind != MetadataKind::PackageJson.label() {
            return Err(CandidateError::NotUnreviewedCandidate);
        }
        let app_name = bounded_name(&document.detected.name)?;
        let workload_hint = match &document.workload_hint {
            Some(name) => {
                Some(Workload::new(name).map_err(|_| CandidateError::NotUnreviewedCandidate)?)
            }
            None => None,
        };
        if !document.approved_capabilities.is_empty() {
            return Err(CandidateError::ApprovedSetNonEmpty);
        }
        if document.unknown_dependencies.len() > MAX_DEPENDENCIES {
            return Err(CandidateError::TooManyDependencies {
                limit: MAX_DEPENDENCIES,
            });
        }
        // The list must be exactly what generation emits: sorted,
        // deduplicated, printable-ASCII verbatim.
        for pair in document.unknown_dependencies.windows(2) {
            if pair[0] >= pair[1] {
                return Err(CandidateError::NotUnreviewedCandidate);
            }
        }
        let unknown_dependencies = document
            .unknown_dependencies
            .iter()
            .map(|name| Dependency::new(name))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            metadata_kind: MetadataKind::PackageJson.label(),
            app_name,
            workload_hint,
            unknown_dependencies,
        })
    }

    /// The constant unreviewed-candidate state label.
    pub fn state(&self) -> &'static str {
        UNREVIEWED_STATE
    }

    /// Whether the candidate requires human review — always true for any
    /// object this module can produce or accept.
    pub fn requires_human_review(&self) -> bool {
        true
    }

    /// The metadata kind label recorded at detection.
    pub fn metadata_kind(&self) -> &str {
        self.metadata_kind
    }

    /// The verbatim detected app name.
    pub fn app_name(&self) -> &str {
        &self.app_name
    }

    /// The validated workload hint, if the app name met the grammar.
    pub fn workload(&self) -> Option<&Workload> {
        self.workload_hint.as_ref()
    }

    /// The explicit unknown-dependency list.
    pub fn unknown_dependencies(&self) -> &[Dependency] {
        &self.unknown_dependencies
    }
}
