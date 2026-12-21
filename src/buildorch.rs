#![forbid(unsafe_code)]
//! Build orchestration over the existing OCI pipeline (INV-001/005/014).
//!
//! Builds run through existing tooling (BuildKit/the OCI ecosystem);
//! this module owns what an orchestrated build leaves behind: the
//! artifact digest, the digest of the declared build script, and the
//! SBOM/provenance links that evidence the output. It never executes a
//! process, never contacts a network, and never holds a key — the
//! architecture keeps those boundaries with the tools themselves.
//!
//! - **Evidence is retained, not reconstructed.** A build record
//!   requires BOTH an SBOM link and a provenance link before it can
//!   publish, and every link must name the SAME artifact digest as the
//!   record — a link from another build refuses (`DigestMismatch`), so
//!   cross-artifact laundering is structurally impossible.
//! - **Build scripts cannot grant runtime authority.** The script
//!   surface is data with no authority fields: a declared reference
//!   carrying a grant/token scheme refuses (`UnsupportedAuthority`),
//!   and the `buildorch` module imports nothing from the grant layer.
//!   Runtime authority flows only through `grant::GrantRegistry` at
//!   admission — a build output is a bare digest, never a privilege.
//! - **Builder credentials cannot ride the output.** Secrets exist in
//!   the spec ONLY as references (`scheme://…`); a literal credential
//!   value refuses (`CredentialLiteral`) before any record exists. The
//!   record carries the script's DIGEST — never the script text or an
//!   environment — so an in-job stdout could not elevate itself into
//!   the record even if the tool leaked one.
//! - **Identity agrees across the record.** The build's declared
//!   builder identity must equal the builder id the provenance link
//!   attests; a disagreement refuses (`EvidenceMismatch`).
//! - **Honest coverage.** The published record's status is the
//!   constant DECLARED: what was retained is named; nothing claims the
//!   artifact runs, is verified, or that the build was hermetic
//!   (INV-014).
//!
//! INV-015: nothing references any provider.

use std::error::Error;
use std::fmt;

use sha2::Sha256;

use crate::oci::Digest;
use crate::provenance::ProvenanceRecord;
use crate::sbom::ScanRecord;

pub const MAX_COMMAND_BYTES: usize = 1024;
pub const MAX_NAME_BYTES: usize = 256;
pub const MAX_INPUTS: usize = 64;
pub const MAX_SECRET_REFS: usize = 8;
/// A single reference is bounded too: a megabyte-long reference is
/// just digest-input inflation.
pub const MAX_SECRET_REF_BYTES: usize = 256;
/// The one status a published build record can carry.
pub const DECLARED_STATUS: &str = "DECLARED";

/// Digest of the canonical script serialization: sha256 over
/// `base-image <hex>\ncommand <bytes>\ninput <name>=<hex>\n…\nsecret
/// <ref>\n…` with inputs and secrets in sorted, duplicate-free order.
fn script_digest_of(
    base_image: &Digest,
    command: &str,
    inputs: &[(String, Digest)],
    secret_refs: &[String],
) -> Digest {
    use sha2::Digest as _;
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"base-image ");
    bytes.extend_from_slice(base_image.digest_string().as_bytes());
    bytes.push(b'\n');
    bytes.extend_from_slice(b"command ");
    bytes.extend_from_slice(command.as_bytes());
    bytes.push(b'\n');
    for (name, digest) in inputs {
        bytes.extend_from_slice(b"input ");
        bytes.extend_from_slice(name.as_bytes());
        bytes.extend_from_slice(b"=");
        bytes.extend_from_slice(digest.digest_string().as_bytes());
        bytes.push(b'\n');
    }
    for reference in secret_refs {
        bytes.extend_from_slice(b"secret ");
        bytes.extend_from_slice(reference.as_bytes());
        bytes.push(b'\n');
    }
    Digest::parse(format!(
        "sha256:{}",
        Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    ))
    .expect("sha256 of a serialized script is a canonical digest")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BuildError {
    /// The spec is missing a required surface or carries an unusable
    /// name/value.
    Underspecified,
    /// A declared secret is a literal credential value, not a
    /// reference — literals refuse before any record exists.
    CredentialLiteral,
    /// A declared surface tried to carry a runtime-authority scheme.
    UnsupportedAuthority,
    /// A retained link names a different artifact than the record.
    DigestMismatch,
    /// The builder identity and the provenance attestation disagree.
    EvidenceMismatch,
    /// The record cannot publish with a link still unretained.
    MissingLinks,
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Underspecified => write!(
                f,
                "the build spec is missing a required surface or carries an unusable name"
            ),
            Self::CredentialLiteral => write!(
                f,
                "a declared secret is a literal credential value; secrets ride references only"
            ),
            Self::UnsupportedAuthority => write!(
                f,
                "a build script cannot carry a runtime-authority scheme; authority is granted at admission, not built"
            ),
            Self::DigestMismatch => {
                write!(f, "a retained link names a different artifact digest")
            }
            Self::EvidenceMismatch => write!(
                f,
                "the declared builder identity and the provenance attestation disagree"
            ),
            Self::MissingLinks => write!(
                f,
                "the build record cannot publish with the SBOM/provenance links unretained"
            ),
        }
    }
}

impl Error for BuildError {}

/// A credential reference must be a URI-scheme reference, never a
/// literal value. The scheme is provider-neutral (INV-015): `vault://`
/// and any other scheme are accepted alike.
fn is_reference(value: &str) -> bool {
    let bytes = value.as_bytes();
    let Some(scheme_end) = value.find("://") else {
        return false;
    };
    let scheme = &value[..scheme_end];
    !scheme.is_empty()
        && scheme
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && bytes[scheme_end..].len() > 3
        && bytes.iter().all(|byte| (0x21..=0x7e).contains(byte))
}

/// Authority schemes a build script may never name.
const AUTHORITY_SCHEMES: [&str; 2] = ["grant:", "token:"];

/// The scheme check normalizes case and leading whitespace before the
/// prefix test: URI schemes are case-insensitive (RFC 3986), and a
/// whitespace-prefixed authority shape must not ride past the scan.
fn carries_authority_scheme(value: &str) -> bool {
    let normalized = value.trim_start().to_ascii_lowercase();
    AUTHORITY_SCHEMES
        .iter()
        .any(|scheme| normalized.starts_with(scheme))
}

/// The validated build spec. Private fields; no malformed script can
/// exist:
/// ```compile_fail
/// use sovereign::buildorch::BuildScript;
/// fn forge() {
///     let script = BuildScript {
///         command: String::new(),
///     };
///     let _ = script;
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildScript {
    base_image: Digest,
    /// The build command, held as an opaque bounded string; it is
    /// executed by the external tool, never by this module, and it
    /// never enters the output record (the record carries the script
    /// digest, not the text).
    command: String,
    inputs: Vec<(String, Digest)>,
    secret_refs: Vec<String>,
    script_digest: Digest,
}

impl BuildScript {
    /// Validate a build spec: pinned base image, opaque bounded
    /// printable-ASCII command, pinned input digests, and
    /// secrets-by-reference only.
    pub fn script(
        base_image: Digest,
        command: &str,
        inputs: Vec<(String, Digest)>,
        secret_refs: &[String],
    ) -> Result<Self, BuildError> {
        let printables = |value: &str| {
            !value.is_empty()
                && value.len() <= MAX_NAME_BYTES
                && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
        };
        if !printables(command) || command.len() > MAX_COMMAND_BYTES {
            return Err(BuildError::Underspecified);
        }
        if carries_authority_scheme(command) {
            return Err(BuildError::UnsupportedAuthority);
        }
        if inputs.len() > MAX_INPUTS {
            return Err(BuildError::Underspecified);
        }
        let mut names: Vec<&str> = Vec::new();
        for (name, _) in &inputs {
            if carries_authority_scheme(name) {
                return Err(BuildError::UnsupportedAuthority);
            }
            if !printables(name) || names.contains(&name.as_str()) {
                return Err(BuildError::Underspecified);
            }
            names.push(name);
        }
        if secret_refs.len() > MAX_SECRET_REFS {
            return Err(BuildError::Underspecified);
        }
        for reference in secret_refs {
            // The authority scan runs FIRST: an uppercase-scheme
            // authority shape would otherwise surface as the weaker
            // credential-literal class.
            if carries_authority_scheme(reference) {
                return Err(BuildError::UnsupportedAuthority);
            }
            if !is_reference(reference) {
                return Err(BuildError::CredentialLiteral);
            }
            if reference.len() > MAX_SECRET_REF_BYTES {
                return Err(BuildError::Underspecified);
            }
        }
        let mut inputs = inputs;
        inputs.sort();
        let mut secret_refs = secret_refs.to_vec();
        secret_refs.sort();
        let script_digest = script_digest_of(&base_image, command, &inputs, &secret_refs);
        Ok(Self {
            base_image,
            command: command.to_owned(),
            inputs,
            secret_refs,
            script_digest,
        })
    }

    /// The pinned base image.
    pub fn base_image(&self) -> &Digest {
        &self.base_image
    }

    /// The opaque command this module never executes or records.
    pub fn command(&self) -> &str {
        &self.command
    }

    /// The pinned inputs (name, digest), in canonical sorted order.
    pub fn inputs(&self) -> &[(String, Digest)] {
        &self.inputs
    }

    /// The secret REFERENCES (secrets themselves are absent by
    /// construction; a literal refused at the constructor).
    pub fn secret_refs(&self) -> &[String] {
        &self.secret_refs
    }

    /// The digest over the canonical script serialization: the identity
    /// the output record retains instead of the script text.
    pub fn script_digest(&self) -> &Digest {
        &self.script_digest
    }
}

/// The builder identity the build DECLARED. Validated printable text,
/// bounded; it must later agree with the provenance attestation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuilderIdentity {
    id: String,
}

impl BuilderIdentity {
    pub fn new(id: impl AsRef<str>) -> Result<Self, BuildError> {
        let id = id.as_ref();
        let ok = !id.is_empty()
            && id.len() <= MAX_NAME_BYTES
            && id.bytes().all(|byte| (0x20..=0x7e).contains(&byte));
        ok.then_some(Self { id: id.to_owned() })
            .ok_or(BuildError::Underspecified)
    }

    pub fn id(&self) -> &str {
        &self.id
    }
}

/// The orchestrated build: the spec, carried until the evidence links
/// have been retained. The tool executes the build; this module keeps
/// the record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildRecord {
    artifact: Digest,
    script: BuildScript,
    builder: BuilderIdentity,
    sbom: Option<ScanRecord>,
    provenance: Option<ProvenanceRecord>,
}

impl BuildRecord {
    /// Open the record for a completed build: the artifact the tool
    /// produced, the validated spec that produced it, and the declared
    /// builder.
    pub fn open(artifact: Digest, script: BuildScript, builder: BuilderIdentity) -> Self {
        Self {
            artifact,
            script,
            builder,
            sbom: None,
            provenance: None,
        }
    }

    /// The artifact this record is about.
    pub fn artifact(&self) -> &Digest {
        &self.artifact
    }

    /// The script spec behind the build.
    pub fn script(&self) -> &BuildScript {
        &self.script
    }

    /// The declared builder identity.
    pub fn builder(&self) -> &BuilderIdentity {
        &self.builder
    }

    /// Retain the SBOM link: the scan must inventory THIS artifact.
    pub fn attach_sbom(&mut self, scan: ScanRecord) -> Result<(), BuildError> {
        if scan.artifact() != &self.artifact {
            return Err(BuildError::DigestMismatch);
        }
        self.sbom = Some(scan);
        Ok(())
    }

    /// Retain the provenance link: the attested subject digest must be
    /// THIS artifact, and the attested builder must agree with the
    /// declared builder identity — two independent surfaces produced by
    /// different tooling must tell the same story.
    pub fn attach_provenance(&mut self, provenance: ProvenanceRecord) -> Result<(), BuildError> {
        if provenance.digest() != &self.artifact {
            return Err(BuildError::DigestMismatch);
        }
        if provenance.builder_id() != self.builder.id() {
            return Err(BuildError::EvidenceMismatch);
        }
        self.provenance = Some(provenance);
        Ok(())
    }

    /// The retained SBOM link, if any.
    pub fn sbom(&self) -> Option<&ScanRecord> {
        self.sbom.as_ref()
    }

    /// The retained provenance link, if any.
    pub fn provenance(&self) -> Option<&ProvenanceRecord> {
        self.provenance.as_ref()
    }

    /// The links still unretained (empty when the record is
    /// publishable).
    pub fn missing_links(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        if self.sbom.is_none() {
            missing.push("sbom");
        }
        if self.provenance.is_none() {
            missing.push("provenance");
        }
        missing
    }

    /// The honest run record: status first, each link's retention
    /// stated. A record whose links are unretained carries
    /// `not-retained`, plainly.
    pub fn run_record(&self) -> String {
        let mut record = format!(
            "status: {DECLARED_STATUS}\nartifact: {}\nscript-digest: {}\nbuilder: {}\n",
            self.artifact.digest_string(),
            self.script.script_digest().digest_string(),
            self.builder.id(),
        );
        match &self.sbom {
            Some(scan) => record.push_str(&format!(
                "link[sbom]: scanner={}/{} packages={} artifact={}\n",
                scan.scanner().name(),
                scan.scanner().version(),
                scan.package_count(),
                scan.artifact().digest_string(),
            )),
            None => record.push_str("link[sbom]: not-retained\n"),
        }
        match &self.provenance {
            Some(provenance) => record.push_str(&format!(
                "link[provenance]: builder={} materials={} artifact={}\n",
                provenance.builder_id(),
                provenance.matched_materials().len(),
                provenance.digest().digest_string(),
            )),
            None => record.push_str("link[provenance]: not-retained\n"),
        }
        record.push_str(
            "coverage: digest-sbom-provenance-links-retained; artifact-executability-and-build-hermeticity-not-claimed\n",
        );
        record
    }

    /// Publish the evidence: BOTH links must be retained. What comes
    /// out is the bare evidence set — no grant, token or lease surface
    /// exists in this module, so a build output has nowhere to acquire
    /// runtime authority (admission alone grants it, via the grant
    /// registry).
    pub fn publish(self) -> Result<PublishedBuild, BuildError> {
        let sbom = self.sbom.ok_or(BuildError::MissingLinks)?;
        let provenance = self.provenance.ok_or(BuildError::MissingLinks)?;
        Ok(PublishedBuild {
            artifact: self.artifact,
            script_digest: self.script.script_digest().clone(),
            builder_id: self.builder.id.clone(),
            sbom,
            provenance,
        })
    }
}

/// The published evidence set for a fully-linked build. Its surface is
/// digests, one builder id and the two links' summaries — no
/// script text, no secret reference, no environment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedBuild {
    artifact: Digest,
    script_digest: Digest,
    builder_id: String,
    sbom: ScanRecord,
    provenance: ProvenanceRecord,
}

impl PublishedBuild {
    pub fn artifact(&self) -> &Digest {
        &self.artifact
    }

    pub fn script_digest(&self) -> &Digest {
        &self.script_digest
    }

    pub fn builder_id(&self) -> &str {
        &self.builder_id
    }

    /// The retained SBOM link.
    pub fn sbom(&self) -> &ScanRecord {
        &self.sbom
    }

    /// The retained provenance link.
    pub fn provenance(&self) -> &ProvenanceRecord {
        &self.provenance
    }

    /// The constant coverage label (INV-014).
    pub fn coverage(&self) -> &'static str {
        "artifact-digest-sbom-provenance-retained-runs-not-claimed"
    }

    /// One summed record line per link, for downstream evidence reports.
    pub fn link_lines(&self) -> [String; 2] {
        [
            format!(
                "link[sbom]: scanner={}/{} packages={}",
                self.sbom.scanner().name(),
                self.sbom.scanner().version(),
                self.sbom.package_count(),
            ),
            format!(
                "link[provenance]: builder={} materials={}",
                self.provenance.builder_id(),
                self.provenance.matched_materials().len(),
            ),
        ]
    }
}
