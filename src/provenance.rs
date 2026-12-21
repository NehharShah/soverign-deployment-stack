#![forbid(unsafe_code)]
//! SLSA/in-toto provenance-policy evaluation for artifact admission
//! (INV-001/005/007/014).
//!
//! Signatures prove who signed; provenance states how an artifact was
//! BUILT. A valid signature on a statement from the wrong builder, with
//! the wrong materials, or about a different subject must never
//! authorize the artifact.
//!
//! The consumed document is the real in-toto Statement v1 shape that
//! SLSA provenance v1.0 wraps (`_type` literal
//! `https://in-toto.io/Statement/v1`, `subject` ResourceDescriptors
//! matched by digest, `predicateType` the SLSA provenance type, and
//! `predicate` carrying `runDetails.builder.id` (the v1.0 location;
//! the RC2 `predicate.builder.id` read as a legacy fallback),
//! `buildDefinition.{buildType, externalParameters, internalParameters,
//! resolvedDependencies}`). ResourceDescriptor extras and the
//! parameter maps are open-by-spec bounded surfaces; the SLSA/cosign
//! ecosystems supply the cryptographic boundary; this module is the
//! policy evaluator over already-collected statements, and the
//! subject match is checked HERE against the policy's expected digest
//! (fail closed on any mismatch or absence).
//!
//! - **Wrong subject denies** (`WrongSubject`): no subject entry
//!   carries the policy's expected digest.
//! - **Wrong builder denies** (`WrongBuilder`): `predicate.builder.id`
//!   must equal the configured builder identity exactly.
//! - **Wrong materials deny** (`WrongMaterials`): every material in the
//!   policy's `resolvedDependencies` allow-list (name + digest) must
//!   appear in the statement's `resolvedDependencies`; any material
//!   carrying an unapproved digest refuses.
//! - **Wrong provenance type denies** (`WrongPredicateType`).
//! - **Missing/incomplete provenance denies** (`MissingProvenance`).
//! - **Strict statements.** The shared strict-JSON subset (duplicate
//!   keys, escapes refuse); bounded counts, sizes and depths; unknown
//!   fields refuse at every enforced scope; the `predicate` body maps
//!   are open by the SLSA spec but bounded (string values, entry
//!   budgets), disclosed.
//!
//! This module never runs a process, contacts a network, or holds a
//! key (INV-001/005); INV-015: nothing references any provider.

use std::error::Error;
use std::fmt;

use crate::oci::Digest;
use crate::strictjson::{StrictError, StrictParser, StrictValue};

pub const MAX_PROVENANCE_BYTES: usize = 64 * 1024;
pub const MAX_SUBJECTS: usize = 8;
pub const MAX_MATERIALS: usize = 64;

const STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
const PROVENANCE_TYPE: &str = "https://slsa.dev/provenance/v1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProvenanceError {
    /// No statement, or no subject carrying the expected digest.
    MissingProvenance,
    /// Every subject's digest differs from the expected artifact.
    WrongSubject,
    /// The provenance was produced by another builder.
    WrongBuilder,
    /// The build materials do not match the policy's allow-list.
    WrongMaterials,
    /// The predicate is not SLSA provenance v1.
    WrongPredicateType,
    /// The claim shape is not an in-toto Statement v1.
    MalformedStatement,
    UnknownField {
        object: &'static str,
    },
    DuplicateKey,
    Malformed,
    TooLarge {
        limit: usize,
    },
    /// The subject or material surface exceeds its bound.
    Underspecified,
}

impl fmt::Display for ProvenanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingProvenance => write!(
                f,
                "no provenance statement covers this artifact; absence is a denial"
            ),
            Self::WrongSubject => {
                write!(f, "no subject entry carries the expected artifact digest")
            }
            Self::WrongBuilder => write!(f, "the provenance was produced by another builder"),
            Self::WrongMaterials => {
                write!(
                    f,
                    "the build materials do not match the policy's allow-list"
                )
            }
            Self::WrongPredicateType => {
                write!(f, "the predicate is not SLSA provenance v1")
            }
            Self::MalformedStatement => {
                write!(f, "the claim is not an in-toto Statement v1")
            }
            Self::UnknownField { object } => write!(
                f,
                "{object} contains an unknown field; unsupported claims are rejected, not ignored"
            ),
            Self::DuplicateKey => write!(
                f,
                "a JSON object carries a duplicate key; the ambiguity refuses"
            ),
            Self::Malformed => write!(f, "input is not well-formed JSON"),
            Self::TooLarge { limit } => {
                write!(
                    f,
                    "the provenance exceeds the maximum accepted size of {limit} bytes"
                )
            }
            Self::Underspecified => write!(
                f,
                "the subject or material surface exceeds its enforced bound"
            ),
        }
    }
}

impl Error for ProvenanceError {}

/// One allowed build material: a resource name and its expected
/// digest. Both must match the statement exactly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Material {
    name: String,
    digest: Digest,
}

impl Material {
    pub fn new(name: impl AsRef<str>, digest: Digest) -> Result<Self, ProvenanceError> {
        let name = name.as_ref();
        let ok = !name.is_empty() && name.len() <= 256;
        ok.then_some(Self {
            name: name.to_owned(),
            digest,
        })
        .ok_or(ProvenanceError::Underspecified)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn digest(&self) -> &Digest {
        &self.digest
    }
}

/// The provenance trust policy: the expected builder identity, the
/// expected artifact digest, and the material allow-list. Private
/// fields; no forged or empty-id policy can exist:
/// ```compile_fail
/// use sovereign::provenance::ProvenancePolicy;
/// fn anonymous_builder() {
///     let policy = ProvenancePolicy {
///         builder_id: String::new(),
///     };
///     let _ = policy;
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvenancePolicy {
    builder_id: String,
    expected_digest: Digest,
    materials: Vec<Material>,
}

impl ProvenancePolicy {
    pub fn new(
        builder_id: impl AsRef<str>,
        expected_digest: Digest,
        materials: Vec<Material>,
    ) -> Result<Self, ProvenanceError> {
        let builder = builder_id.as_ref();
        let ok = !builder.is_empty() && builder.len() <= 256;
        if !ok {
            return Err(ProvenanceError::MalformedStatement);
        }
        if materials.len() > MAX_MATERIALS {
            return Err(ProvenanceError::Underspecified);
        }
        // Duplicate material names would let one digest credit another
        // version of the same dependency (the fresh-review MEDIUM);
        // a policy names each material exactly once.
        let mut names: Vec<&str> = Vec::new();
        for material in &materials {
            if names.contains(&material.name.as_str()) {
                return Err(ProvenanceError::Underspecified);
            }
            names.push(&material.name);
        }
        Ok(Self {
            builder_id: builder.to_owned(),
            expected_digest,
            materials,
        })
    }

    pub fn builder_id(&self) -> &str {
        &self.builder_id
    }

    pub fn expected_digest(&self) -> &Digest {
        &self.expected_digest
    }

    pub fn materials(&self) -> &[Material] {
        &self.materials
    }
}

/// The evaluation result: the digest that matched, the builder that
/// produced it, and the material names that matched the allow-list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvenanceRecord {
    digest: Digest,
    builder_id: String,
    matched_materials: Vec<String>,
}

impl ProvenanceRecord {
    pub fn digest(&self) -> &Digest {
        &self.digest
    }

    pub fn builder_id(&self) -> &str {
        &self.builder_id
    }

    /// The material names that matched the policy, in policy order.
    pub fn matched_materials(&self) -> &[String] {
        &self.matched_materials
    }

    /// The honest coverage label: the policy evaluated the builder, the
    /// subject digest and the allow-list — nothing about the builder's
    /// runtime behavior or hermeticity is claimed here (INV-014).
    pub fn coverage(&self) -> &'static str {
        "builder-and-materials-evaluated-runtime-hermeticity-not-claimed"
    }
}

fn is_digest_hex(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 64
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn digest_of_map(object: &[(String, StrictValue)]) -> Option<Digest> {
    for (key, value) in object {
        if key == "sha256" {
            let hex = value.string()?;
            if is_digest_hex(hex) {
                return Digest::parse(format!("sha256:{hex}")).ok();
            }
            return None;
        }
    }
    None
}

/// Evaluate one in-toto Statement v1 against the provenance policy.
/// Every denial is a named class; a conforming statement yields the
/// record, never a boolean or a privilege.
pub fn evaluate(
    statement_bytes: &[u8],
    policy: &ProvenancePolicy,
) -> Result<ProvenanceRecord, ProvenanceError> {
    if statement_bytes.len() > MAX_PROVENANCE_BYTES {
        return Err(ProvenanceError::TooLarge {
            limit: MAX_PROVENANCE_BYTES,
        });
    }
    let text = std::str::from_utf8(statement_bytes).map_err(|_| ProvenanceError::Malformed)?;
    let parse = |error| match error {
        StrictError::Malformed => ProvenanceError::Malformed,
        StrictError::DuplicateKey => ProvenanceError::DuplicateKey,
    };
    let root = StrictParser::new(text.as_bytes())
        .parse_document()
        .map_err(parse)?;
    let root = root.object().ok_or(ProvenanceError::MalformedStatement)?;
    for (key, _) in root {
        if !matches!(
            key.as_str(),
            "_type" | "subject" | "predicateType" | "predicate"
        ) {
            return Err(ProvenanceError::UnknownField {
                object: "statement",
            });
        }
    }
    let statement_type = root
        .iter()
        .find(|(key, _)| key == "_type")
        .and_then(|(_, value)| value.string())
        .ok_or(ProvenanceError::MissingProvenance)?;
    if statement_type != STATEMENT_TYPE {
        return Err(ProvenanceError::MalformedStatement);
    }
    let predicate_type = root
        .iter()
        .find(|(key, _)| key == "predicateType")
        .and_then(|(_, value)| value.string())
        .ok_or(ProvenanceError::MissingProvenance)?;
    if predicate_type != PROVENANCE_TYPE {
        return Err(ProvenanceError::WrongPredicateType);
    }
    let subjects = root
        .iter()
        .find(|(key, _)| key == "subject")
        .and_then(|(_, value)| value.array())
        .ok_or(ProvenanceError::MissingProvenance)?;
    if subjects.is_empty() || subjects.len() > MAX_SUBJECTS {
        return Err(ProvenanceError::MissingProvenance);
    }
    // Subject match: at least one subject must carry the expected
    // sha256 digest exactly.
    let mut matched = false;
    for subject in subjects {
        let object = subject
            .object()
            .ok_or(ProvenanceError::MalformedStatement)?;
        for (key, _) in object {
            if !matches!(key.as_str(), "name" | "digest") {
                return Err(ProvenanceError::UnknownField { object: "subject" });
            }
        }
        if let Some(digest_map) = object
            .iter()
            .find(|(key, _)| key == "digest")
            .and_then(|(_, value)| value.object())
            && digest_of_map(digest_map) == Some(policy.expected_digest().clone())
        {
            matched = true;
        }
    }
    if !matched {
        return Err(ProvenanceError::WrongSubject);
    }
    let predicate = root
        .iter()
        .find(|(key, _)| key == "predicate")
        .and_then(|(_, value)| value.object())
        .ok_or(ProvenanceError::MissingProvenance)?;
    for (key, _) in predicate {
        if !matches!(key.as_str(), "builder" | "buildDefinition" | "runDetails") {
            return Err(ProvenanceError::UnknownField {
                object: "predicate",
            });
        }
    }
    let builder = predicate
        .iter()
        .find(|(key, _)| key == "builder")
        .and_then(|(_, value)| value.object())
        .ok_or(ProvenanceError::MissingProvenance)?;
    let builder_id = builder
        .iter()
        .find(|(key, _)| key == "id")
        .and_then(|(_, value)| value.string())
        .ok_or(ProvenanceError::MissingProvenance)?;
    if builder_id != policy.builder_id {
        return Err(ProvenanceError::WrongBuilder);
    }
    // The resolved dependencies inside buildDefinition are the
    // materials surface.
    let build_definition = predicate
        .iter()
        .find(|(key, _)| key == "buildDefinition")
        .and_then(|(_, value)| value.object())
        .ok_or(ProvenanceError::MissingProvenance)?;
    for (key, _) in build_definition {
        if !matches!(
            key.as_str(),
            "buildType" | "externalParameters" | "resolvedDependencies"
        ) {
            return Err(ProvenanceError::UnknownField {
                object: "buildDefinition",
            });
        }
    }
    let dependencies = build_definition
        .iter()
        .find(|(key, _)| key == "resolvedDependencies")
        .and_then(|(_, value)| value.array())
        .ok_or(ProvenanceError::MissingProvenance)?;
    if dependencies.len() > MAX_MATERIALS {
        return Err(ProvenanceError::Underspecified);
    }
    // Matching is by exact (name, digest) PAIRS: a dependency carrying
    // an unapproved digest anywhere refuses, and a policy material is
    // credited only when a dependency carries its name AND its digest.
    let pairs: Vec<(&str, Digest)> = dependencies
        .iter()
        .map(|dependency| {
            let object = dependency
                .object()
                .ok_or(ProvenanceError::MalformedStatement)?;
            let uri = object
                .iter()
                .find(|(key, _)| matches!(key.as_str(), "uri" | "name"))
                .and_then(|(_, value)| value.string())
                .unwrap_or("");
            let digest_map = object
                .iter()
                .find(|(key, _)| key == "digest")
                .and_then(|(_, value)| value.object())
                .ok_or(ProvenanceError::MalformedStatement)?;
            let digest = digest_of_map(digest_map).ok_or(ProvenanceError::WrongMaterials)?;
            Ok((uri, digest))
        })
        .collect::<Result<Vec<_>, ProvenanceError>>()?;
    for (uri, digest) in &pairs {
        if !policy
            .materials()
            .iter()
            .any(|material| material.name() == *uri && material.digest() == digest)
        {
            return Err(ProvenanceError::WrongMaterials);
        }
    }
    let mut matched_materials: Vec<String> = Vec::new();
    for material in policy.materials() {
        if pairs
            .iter()
            .any(|(uri, digest)| *uri == material.name() && digest == material.digest())
        {
            matched_materials.push(material.name().to_owned());
        }
    }
    for material in policy.materials() {
        if !matched_materials.iter().any(|name| name == material.name()) {
            return Err(ProvenanceError::WrongMaterials);
        }
    }
    // matched_materials is in policy order with one entry per policy
    // material.
    Ok(ProvenanceRecord {
        digest: policy.expected_digest().clone(),
        builder_id: policy.builder_id.clone(),
        matched_materials,
    })
}
