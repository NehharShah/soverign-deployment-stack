#![forbid(unsafe_code)]
//! Strict versioned deployment manifest: a reviewable authority declaration.
//!
//! Parsing succeeds only for the documented minimal schema at a supported
//! version. Every deviation — unknown fields, unknown constraint kinds,
//! duplicate keys, implicit defaults, oversized or overly deep input — is a
//! rejection with a diagnostic naming the schema object or field; user values
//! are never echoed back. A parsed manifest is a declaration composed from the
//! [`crate::authority`] primitives: it grants no authority, implies no
//! admission, and is not evidence of enforcement (ADR-0004, INV-014).

use std::collections::HashSet;
use std::error::Error;
use std::fmt;

use serde::Deserialize;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::Number;

use crate::authority::{Capability, Constraint, Operation, Resource, ValidationError, Workload};

/// Maximum accepted manifest size in bytes.
pub const MAX_BYTES: usize = 16 * 1024;
/// Maximum accepted JSON nesting depth, counted from the root object.
pub const MAX_DEPTH: usize = 8;
/// Maximum accepted capabilities in one manifest.
pub const MAX_CAPABILITIES: usize = 64;

/// Only version 1 exists. A new version is a new schema, never a silent upgrade.
const SUPPORTED_VERSION: u64 = 1;

/// Invalid input is rejected, never repaired, defaulted or silently discarded.
///
/// Diagnostics name schema objects and fields; they never echo input values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManifestError {
    Utf8,
    TooLarge {
        limit: usize,
    },
    TooDeep {
        limit: usize,
    },
    TooManyCapabilities {
        limit: usize,
    },
    Malformed {
        line: usize,
        column: usize,
    },
    UnsupportedVersion,
    MissingVersion,
    UnknownField {
        object: &'static str,
    },
    MissingField {
        object: &'static str,
        field: &'static str,
    },
    WrongType {
        field: &'static str,
        expected: &'static str,
    },
    /// A known schema field appeared twice at one nesting level. Last-write-wins
    /// is unacceptable for reviewable authority; neither occurrence is used.
    DuplicateKey {
        object: &'static str,
    },
    DuplicateField {
        field: &'static str,
    },
    Invalid(ValidationError),
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Utf8 => write!(f, "manifest must be valid UTF-8"),
            Self::TooLarge { limit } => {
                write!(
                    f,
                    "manifest exceeds the maximum accepted size of {limit} bytes"
                )
            }
            Self::TooDeep { limit } => {
                write!(f, "manifest exceeds the maximum accepted depth of {limit}")
            }
            Self::TooManyCapabilities { limit } => {
                write!(f, "manifest exceeds the maximum of {limit} capabilities")
            }
            Self::Malformed { line, column } => write!(
                f,
                "manifest is not well-formed JSON: parse error at line {line} column {column}"
            ),
            Self::UnsupportedVersion => write!(
                f,
                "manifest version is not supported by this parser; no version is inferred"
            ),
            Self::MissingVersion => write!(
                f,
                "manifest has no version field; none is assumed, that would be a silent default"
            ),
            Self::UnknownField { object } => write!(
                f,
                "{object} contains an unknown field; unsupported features are rejected, not ignored"
            ),
            Self::MissingField { object, field } => {
                write!(f, "{object} is missing its {field} field")
            }
            Self::WrongType { field, expected } => {
                write!(f, "{field} must be {expected}")
            }
            Self::DuplicateKey { object } => write!(
                f,
                "{object} contains a duplicate field; reviewable authority has no last-write-wins"
            ),
            Self::DuplicateField { field } => {
                write!(f, "{field} appears more than once in the manifest")
            }
            Self::Invalid(error) => write!(f, "{error}"),
        }
    }
}

impl Error for ManifestError {}

impl From<ValidationError> for ManifestError {
    fn from(error: ValidationError) -> Self {
        Self::Invalid(error)
    }
}

/// A parsed version-1 deployment manifest.
///
/// Constructing one does not deploy anything, establish workload identity or
/// authorize a capability. Parsing is the only entry point; the fields are
/// private so no manifest exists that the strict parser has not fully checked:
/// ```compile_fail
/// use sovereign::authority::Workload;
/// use sovereign::manifest::Manifest;
/// let manifest = Manifest {
///     version: 1, workload: Workload::new("w").unwrap(), capabilities: Vec::new(),
/// };
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    version: Version,
    workload: Workload,
    capabilities: Vec<Capability>,
}

/// A supported manifest version. Only the parser produces these, for the one
/// supported value; no future version can be forged by constructing the type:
/// ```compile_fail
/// use sovereign::manifest::Version;
/// let version = Version(2);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Version(u64);

impl Manifest {
    /// Parse one complete manifest document. Trailing whitespace after the
    /// document is ignored; any other trailing content is rejected, and all
    /// bounds are enforced before conversion.
    pub fn parse(input: &[u8]) -> Result<Self, ManifestError> {
        if input.len() > MAX_BYTES {
            return Err(ManifestError::TooLarge { limit: MAX_BYTES });
        }
        let text = std::str::from_utf8(input).map_err(|_| ManifestError::Utf8)?;
        let tree = StrictJson::parse(text)?;
        Self::from_tree(tree)
    }

    /// The supported schema version of this manifest.
    pub fn version(&self) -> u64 {
        self.version.0
    }

    /// The single declared workload. A declaration, not a host-attested identity.
    pub fn workload(&self) -> &Workload {
        &self.workload
    }

    /// The declared capabilities, in manifest order. Declarations, not grants.
    pub fn capabilities(&self) -> &[Capability] {
        &self.capabilities
    }

    fn from_tree(tree: StrictJson) -> Result<Self, ManifestError> {
        tree_depth(&tree, 1)?;
        let root = ObjectRef::new(&tree, "manifest")?;
        root.reject_unknown("manifest", &["version", "workload", "capabilities"])?;
        let version = match root.field("manifest", "version")? {
            Some(StrictJson::Number(number)) => {
                let value = number.as_u64().ok_or(ManifestError::UnsupportedVersion)?;
                if value != SUPPORTED_VERSION {
                    return Err(ManifestError::UnsupportedVersion);
                }
                Version(value)
            }
            Some(_) => {
                return Err(ManifestError::WrongType {
                    field: "version",
                    expected: "an integer",
                });
            }
            None => return Err(ManifestError::MissingVersion),
        };
        let workload = Workload::new(root.string("manifest", "workload")?)?;
        let entries = root.array("capabilities")?;
        if entries.len() > MAX_CAPABILITIES {
            return Err(ManifestError::TooManyCapabilities {
                limit: MAX_CAPABILITIES,
            });
        }
        let mut seen: HashSet<String> = HashSet::new();
        let mut capabilities = Vec::with_capacity(entries.len());
        for entry in entries {
            let capability = Self::capability(entry, &workload, &mut seen)?;
            capabilities.push(capability);
        }
        Ok(Self {
            version,
            workload,
            capabilities,
        })
    }

    fn capability(
        tree: &StrictJson,
        workload: &Workload,
        seen: &mut HashSet<String>,
    ) -> Result<Capability, ManifestError> {
        let object = ObjectRef::new(tree, "capability")?;
        object.reject_unknown(
            "capability",
            &["name", "operation", "resource", "constraints"],
        )?;
        let name = object.string("capability", "name")?;
        if !seen.insert(name.clone()) {
            return Err(ManifestError::DuplicateField {
                field: "capability.name",
            });
        }
        let operation = Operation::new(object.string("capability", "operation")?)?;
        let resource = Self::resource(object.field("capability", "resource")?.ok_or(
            ManifestError::MissingField {
                object: "capability",
                field: "resource",
            },
        )?)?;
        let constraints = Self::constraints(object.field("capability", "constraints")?.ok_or(
            ManifestError::MissingField {
                object: "capability",
                field: "constraints",
            },
        )?)?;
        Capability::new(name, workload.clone(), operation, resource, constraints)
            .map_err(Into::into)
    }

    fn resource(tree: &StrictJson) -> Result<Resource, ManifestError> {
        let object = ObjectRef::new(tree, "resource")?;
        object.reject_unknown("resource", &["namespace", "owner", "name"])?;
        Resource::new(
            object.string("resource", "namespace")?,
            object.string("resource", "owner")?,
            object.string("resource", "name")?,
        )
        .map_err(Into::into)
    }

    fn constraints(tree: &StrictJson) -> Result<Vec<Constraint>, ManifestError> {
        let entries = match tree {
            StrictJson::Array(items) => items.as_slice(),
            _ => {
                return Err(ManifestError::WrongType {
                    field: "capability.constraints",
                    expected: "a JSON array",
                });
            }
        };
        let mut constraints = Vec::with_capacity(entries.len());
        for entry in entries {
            let object = ObjectRef::new(entry, "constraint")?;
            object.reject_unknown("constraint", &["kind", "limit"])?;
            let kind = object.string("constraint", "kind")?;
            let limit = match object.field("constraint", "limit")? {
                Some(StrictJson::Number(number)) => {
                    number.as_u64().ok_or(ManifestError::WrongType {
                        field: "constraint.limit",
                        expected: "an unsigned integer",
                    })?
                }
                Some(_) => {
                    return Err(ManifestError::WrongType {
                        field: "constraint.limit",
                        expected: "an unsigned integer",
                    });
                }
                None => {
                    return Err(ManifestError::MissingField {
                        object: "constraint",
                        field: "limit",
                    });
                }
            };
            let constraint = match kind.as_str() {
                "max_request_bytes" => Constraint::max_request_bytes(limit),
                "max_response_bytes" => Constraint::max_response_bytes(limit),
                // Unknown kinds are admission failures, never erased fields.
                _ => {
                    return Err(ManifestError::UnknownField {
                        object: "constraint.kind",
                    });
                }
            }
            .map_err(ManifestError::Invalid)?;
            constraints.push(constraint);
        }
        // The capability constructor canonicalises order and rejects duplicate
        // constraint kinds; parsing therefore never widens a declared limit.
        Ok(constraints)
    }
}

/// Enforce the documented depth budget over the whole parsed tree, including
/// positions the typed conversion never visits.
fn tree_depth(value: &StrictJson, depth: usize) -> Result<(), ManifestError> {
    if depth > MAX_DEPTH {
        return Err(ManifestError::TooDeep { limit: MAX_DEPTH });
    }
    match value {
        StrictJson::Object(entries) => {
            for (_, value) in entries {
                tree_depth(value, depth + 1)?;
            }
        }
        StrictJson::Array(items) => {
            for value in items {
                tree_depth(value, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// A borrowed JSON object with duplicate-aware, closed-set field access.
struct ObjectRef<'a> {
    entries: &'a [(String, StrictJson)],
    object: &'static str,
}

impl<'a> ObjectRef<'a> {
    fn new(tree: &'a StrictJson, object: &'static str) -> Result<Self, ManifestError> {
        match tree {
            StrictJson::Object(entries) => Ok(Self { entries, object }),
            _ => Err(ManifestError::WrongType {
                field: object,
                expected: "a JSON object",
            }),
        }
    }

    /// Unsupported features are rejections, not ignored input (INV-011/012).
    fn reject_unknown(&self, object: &'static str, allowed: &[&str]) -> Result<(), ManifestError> {
        for (key, _) in self.entries {
            if !allowed.contains(&key.as_str()) {
                return Err(ManifestError::UnknownField { object });
            }
        }
        Ok(())
    }

    /// Fetch one field. A duplicate occurrence is a rejection; neither wins.
    fn field(
        &self,
        object: &'static str,
        name: &'static str,
    ) -> Result<Option<&'a StrictJson>, ManifestError> {
        let mut found = None;
        let mut occurrences = 0;
        for (key, value) in self.entries {
            if key == name {
                occurrences += 1;
                found = Some(value);
            }
        }
        if occurrences > 1 {
            return Err(ManifestError::DuplicateKey { object });
        }
        Ok(found)
    }

    fn require(
        &self,
        object: &'static str,
        name: &'static str,
    ) -> Result<&'a StrictJson, ManifestError> {
        self.field(object, name)?
            .ok_or(ManifestError::MissingField {
                object,
                field: name,
            })
    }

    fn string(&self, object: &'static str, name: &'static str) -> Result<String, ManifestError> {
        match self.require(object, name)? {
            StrictJson::String(value) => Ok(value.clone()),
            _ => Err(ManifestError::WrongType {
                field: name,
                expected: "a string",
            }),
        }
    }

    fn array(&self, name: &'static str) -> Result<&'a [StrictJson], ManifestError> {
        match self.require(self.object, name)? {
            StrictJson::Array(items) => Ok(items),
            _ => Err(ManifestError::WrongType {
                field: name,
                expected: "a JSON array",
            }),
        }
    }
}

/// A parsed JSON tree. The visitor keeps every entry, so duplicate keys survive
/// parsing and are rejected with object context during conversion; `serde`'s
/// derived last-write-wins behaviour is never used. `serde_json`'s own
/// recursion bound protects the visitor while building the tree.
#[derive(Clone, Debug, PartialEq)]
enum StrictJson {
    Null,
    Bool(bool),
    Number(Number),
    String(String),
    Array(Vec<StrictJson>),
    Object(Vec<(String, StrictJson)>),
}

impl StrictJson {
    fn parse(text: &str) -> Result<Self, ManifestError> {
        // Position only: no token or message text from the parser is retained,
        // so a malformed-document diagnostic cannot echo input values by
        // construction.
        serde_json::from_str::<Self>(text).map_err(|error| ManifestError::Malformed {
            line: error.line(),
            column: error.column(),
        })
    }
}

impl<'de> Deserialize<'de> for StrictJson {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StrictVisitor;

        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = StrictJson;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("any JSON value")
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(StrictJson::Null)
            }

            fn visit_bool<E: de::Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(StrictJson::Bool(value))
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(StrictJson::Number(Number::from(value)))
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
                Ok(StrictJson::Number(Number::from(value)))
            }

            fn visit_f64<E: de::Error>(self, value: f64) -> Result<Self::Value, E> {
                Ok(StrictJson::Number(
                    Number::from_f64(value).ok_or_else(|| E::custom("number out of range"))?,
                ))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(StrictJson::String(value.to_owned()))
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<Self::Value, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = sequence.next_element_seed(Seed)? {
                    items.push(item);
                }
                Ok(StrictJson::Array(items))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut entries: Vec<(String, StrictJson)> = Vec::new();
                while let Some(key) = map.next_key_seed(KeySeed)? {
                    let value = map.next_value_seed(Seed)?;
                    entries.push((key, value));
                }
                Ok(StrictJson::Object(entries))
            }
        }

        struct Seed;

        impl<'de> DeserializeSeed<'de> for Seed {
            type Value = StrictJson;

            fn deserialize<D: de::Deserializer<'de>>(
                self,
                deserializer: D,
            ) -> Result<Self::Value, D::Error> {
                deserializer.deserialize_any(StrictVisitor)
            }
        }

        struct KeySeed;

        impl<'de> DeserializeSeed<'de> for KeySeed {
            type Value = String;

            fn deserialize<D: de::Deserializer<'de>>(
                self,
                deserializer: D,
            ) -> Result<Self::Value, D::Error> {
                String::deserialize(deserializer)
            }
        }

        deserializer.deserialize_any(StrictVisitor)
    }
}
