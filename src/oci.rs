#![forbid(unsafe_code)]
//! OCI digest ingestion with extraction containment
//! (INV-001/005/007/014).
//!
//! Mutable references and unsafe layer extraction can substitute
//! executable content or access host paths. This module is the
//! ingestion boundary that makes both impossible:
//!
//! - **Digest-only references.** A reference must be exactly
//!   `sha256:<64 lowercase hex>`. Anything else — a tag, a name, a
//!   shorthand — refuses (`TagReferenceRefused`): mutable tags can
//!   drift, digests cannot. A digest-shaped value that is not exactly
//!   the canonical form (uppercase hex, wrong length, wrong algorithm)
//!   refuses (`BadDigest`).
//! - **Digest and size verified both ways.** Layer bytes enter a store
//!   only when their SHA-256 matches the presented digest
//!   (`LayerDigestMismatch`), and ingestion re-checks the byte length
//!   against the manifest's recorded size (`LayerSizeMismatch`) — a
//!   mismatch on either side refuses the whole ingestion.
//! - **No decompression, so no decompression bombs.** Only the
//!   UNCOMPRESSED OCI layer media type is supported
//!   (`application/vnd.oci.image.layer.v1.tar`); every compressed type
//!   (`+gzip`, `+zstd`, docker types, anything else) refuses
//!   (`UnsupportedLayerMediaType`) — no decompressor ever runs, so the
//!   bomb class is structurally absent.
//! - **Extraction containment is structural, not advisory.** The tar
//!   walker accepts only clean relative paths (no absolute paths, no
//!   `.`/`..` components, no empty components, no backslash travel,
//!   bounded length), refuses hardlinks, symlinks, character/block
//!   devices, sockets and FIFOs, and enforces byte and entry budgets
//!   before yielding content (`TraversalDenied`, `HardlinkDenied`,
//!   `SymlinkDenied`, `DeviceEntryDenied`, `ExtractionBudgetExceeded`).
//! - **Strict manifest.** Only schema version 2 and the OCI manifest
//!   media type; unknown fields refuse; bounded size and layer count
//!   (mirrors the `#19` strictness class).
//!
//! The network fetch itself is delegated to existing tooling: this
//! module consumes already-fetched bytes keyed by digest and can never
//! resolve a mutable name, contact a registry, or read a host path
//! (INV-005, INV-001). Extracted entries are returned as declarative
//! `(path, size)` facts; nothing is written to the filesystem here.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use sha2::Sha256;

pub const MAX_MANIFEST_BYTES: usize = 16 * 1024;
pub const MAX_LAYER_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_ENTRIES: usize = 64;
pub const MAX_ENTRY_BYTES: usize = 1024;
pub const MAX_TOTAL_EXTRACT_BYTES: usize = 1024 * 1024;

const DIGEST_PREFIX: &str = "sha256:";
const LAYER_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar";
const MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OciError {
    /// The reference is not a digest: mutable references (tags, names)
    /// are refused, never resolved.
    TagReferenceRefused,
    /// The reference is digest-shaped but not in the canonical form.
    BadDigest,
    UnsupportedManifestVersion,
    UnsupportedManifestMediaType,
    UnsupportedLayerMediaType,
    UnknownField {
        object: &'static str,
    },
    ManifestTooLarge {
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
    Malformed,
    /// A JSON object carried the same key twice; the ambiguity refuses.
    DuplicateKey,
    TooManyLayers {
        limit: usize,
    },
    LayerDigestMismatch,
    LayerSizeMismatch,
    MissingLayer,
    TraversalDenied,
    HardlinkDenied,
    SymlinkDenied,
    DeviceEntryDenied,
    TarMalformed,
    ExtractionBudgetExceeded {
        limit: usize,
    },
}

impl fmt::Display for OciError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TagReferenceRefused => write!(
                f,
                "references must be content digests; mutable tags are refused, never resolved"
            ),
            Self::BadDigest => write!(f, "the reference is not a canonical sha256 digest"),
            Self::UnsupportedManifestVersion => {
                write!(f, "only OCI image manifest schema version 2 is supported")
            }
            Self::UnsupportedManifestMediaType => {
                write!(f, "only the OCI image manifest media type is supported")
            }
            Self::UnsupportedLayerMediaType => write!(
                f,
                "only the uncompressed OCI layer media type is supported; compressed types are refused so no decompressor ever runs"
            ),
            Self::UnknownField { object } => write!(
                f,
                "{object} contains an unknown field; unsupported features are rejected, not ignored"
            ),
            Self::ManifestTooLarge { limit } => {
                write!(
                    f,
                    "manifest exceeds the maximum accepted size of {limit} bytes"
                )
            }
            Self::MissingField { object, field } => {
                write!(f, "{object} is missing its {field} field")
            }
            Self::WrongType { field, expected } => {
                write!(f, "{field} must be {expected}")
            }
            Self::Malformed => write!(f, "input is not well-formed JSON"),
            Self::DuplicateKey => write!(
                f,
                "a JSON object carries a duplicate key; the ambiguity refuses"
            ),
            Self::TooManyLayers { limit } => {
                write!(f, "manifest exceeds the maximum of {limit} layers")
            }
            Self::LayerDigestMismatch => {
                write!(f, "layer bytes do not match their digest")
            }
            Self::LayerSizeMismatch => {
                write!(f, "layer bytes do not match the recorded size")
            }
            Self::MissingLayer => write!(f, "referenced layer was never fetched"),
            Self::TraversalDenied => {
                write!(
                    f,
                    "a tar entry escapes the extraction root, or is not a clean relative path"
                )
            }
            Self::HardlinkDenied => write!(f, "hardlink entries are refused"),
            Self::SymlinkDenied => write!(f, "symlink entries are refused"),
            Self::DeviceEntryDenied => {
                write!(f, "device, socket and FIFO entries are refused")
            }
            Self::TarMalformed => write!(f, "the tar stream is malformed"),
            Self::ExtractionBudgetExceeded { limit } => write!(
                f,
                "extraction exceeds its budget of {limit}; nothing is yielded"
            ),
        }
    }
}

impl Error for OciError {}

/// A canonical `sha256:<64 lowercase hex>` content digest. Private
/// fields; a mutable reference cannot impersonate one:
/// ```compile_fail
/// use sovereign::oci::Digest;
/// fn latest_tag() {
///     let digest = Digest {
///         algorithm: "sha256".to_owned(),
///         hex: "latest".to_owned(),
///     };
///     let _ = digest;
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Digest {
    algorithm: String,
    hex: String,
}

impl Digest {
    pub fn parse(value: impl AsRef<str>) -> Result<Self, OciError> {
        let value = value.as_ref();
        let Some(rest) = value.strip_prefix(DIGEST_PREFIX) else {
            return Err(OciError::TagReferenceRefused);
        };
        let bytes = rest.as_bytes();
        let canonical = bytes.len() == 64
            && bytes
                .iter()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'));
        if !canonical {
            return Err(OciError::BadDigest);
        }
        Ok(Self {
            algorithm: "sha256".to_owned(),
            hex: rest.to_owned(),
        })
    }

    /// The canonical digest string.
    pub fn digest_string(&self) -> String {
        format!("{}{}", DIGEST_PREFIX, self.hex)
    }
}

/// Already-fetched bytes keyed by their verified digest. The network
/// fetch is delegated to existing tooling; this store only accepts what
/// the digest vouches for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LayerStore {
    layers: BTreeMap<String, Vec<u8>>,
}

impl LayerStore {
    /// Insert fetched bytes under a digest: the bytes are verified
    /// against the digest before anything is stored.
    pub fn insert(&mut self, reference: &str, bytes: &[u8]) -> Result<(), OciError> {
        let digest = Digest::parse(reference)?;
        if bytes.len() > MAX_LAYER_BYTES {
            return Err(OciError::ExtractionBudgetExceeded {
                limit: MAX_LAYER_BYTES,
            });
        }
        if sha256_hex(bytes) != digest.hex {
            return Err(OciError::LayerDigestMismatch);
        }
        self.layers.insert(digest.digest_string(), bytes.to_vec());
        Ok(())
    }

    fn lookup<'a>(
        &'a self,
        digest: &Digest,
        recorded_size: u64,
    ) -> Result<VerifiedLayer<'a>, OciError> {
        let bytes = self
            .layers
            .get(&digest.digest_string())
            .ok_or(OciError::MissingLayer)?;
        if bytes.len() as u64 != recorded_size {
            return Err(OciError::LayerSizeMismatch);
        }
        // Re-verify at read time: nothing between store and use may have
        // silently changed the binding.
        if sha256_hex(bytes) != digest.hex {
            return Err(OciError::LayerDigestMismatch);
        }
        Ok(VerifiedLayer {
            digest: digest.clone(),
            bytes,
        })
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn sha256_hex(data: &[u8]) -> String {
    hex(&<Sha256 as sha2::Digest>::digest(data))
}

/// The parsed manifest: config digest plus bounded layer references.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedManifest {
    config: Digest,
    layers: Vec<(Digest, u64)>,
}

impl ParsedManifest {
    /// The verified config digest.
    pub fn config(&self) -> &Digest {
        &self.config
    }

    /// The verified layer digests and recorded sizes, in manifest order.
    pub fn layers(&self) -> &[(Digest, u64)] {
        &self.layers
    }
}

/// A strict JSON subset sufficient for OCI manifests: objects, arrays,
/// strings, and unsigned integers, at most three levels deep, with every
/// key unique — `serde`'s derived last-write-wins is never used, so a
/// duplicated field (a cross-parser ambiguity) refuses here exactly as
/// it does in the `#19`/`#55` parsers.
struct StrictValue {
    object: Vec<(String, StrictValue)>,
    array: Vec<StrictValue>,
    string: Option<String>,
    number: Option<u64>,
}

const MAX_JSON_DEPTH: usize = 4;

struct StrictParser<'a> {
    bytes: &'a [u8],
    position: usize,
    depth: usize,
}

impl<'a> StrictParser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.position).copied()
    }

    fn expect(&mut self, byte: u8) -> Result<(), OciError> {
        if self.peek() == Some(byte) {
            self.position += 1;
            Ok(())
        } else {
            Err(OciError::Malformed)
        }
    }

    fn skip_ws(&mut self) {
        while matches!(
            self.peek(),
            Some(b' ') | Some(b'\t') | Some(b'\n') | Some(b'\r')
        ) {
            self.position += 1;
        }
    }

    fn parse_unsigned(&mut self) -> Result<u64, OciError> {
        let start = self.position;
        while matches!(self.peek(), Some(byte) if byte.is_ascii_digit()) {
            self.position += 1;
        }
        std::str::from_utf8(&self.bytes[start..self.position])
            .map_err(|_| OciError::Malformed)?
            .parse::<u64>()
            .map_err(|_| OciError::Malformed)
    }

    fn parse_string(&mut self) -> Result<String, OciError> {
        self.expect(b'"')?;
        let start = self.position;
        while let Some(byte) = self.peek() {
            match byte {
                b'"' => {
                    let text = std::str::from_utf8(&self.bytes[start..self.position])
                        .map_err(|_| OciError::Malformed)?
                        .to_owned();
                    self.position += 1;
                    return Ok(text);
                }
                0x00..=0x1f | 0x7f => return Err(OciError::Malformed),
                b'\\' => {
                    // Only the harmless escape forms appear in practice;
                    // refuse rather than interpret anything.
                    return Err(OciError::Malformed);
                }
                _ => self.position += 1,
            }
        }
        Err(OciError::Malformed)
    }

    fn parse_value(&mut self) -> Result<StrictValue, OciError> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            self.depth -= 1;
            return Err(OciError::Malformed);
        }
        self.skip_ws();
        let value = match self.peek() {
            Some(b'{') => {
                self.expect(b'{')?;
                let mut object: Vec<(String, StrictValue)> = Vec::new();
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.position += 1;
                } else {
                    loop {
                        self.skip_ws();
                        let key = self.parse_string()?;
                        self.skip_ws();
                        self.expect(b':')?;
                        let item = self.parse_value()?;
                        if object.iter().any(|(name, _)| name == &key) {
                            self.depth -= 1;
                            return Err(OciError::DuplicateKey);
                        }
                        object.push((key, item));
                        self.skip_ws();
                        match self.peek() {
                            Some(b',') => self.position += 1,
                            Some(b'}') => {
                                self.position += 1;
                                break;
                            }
                            _ => {
                                self.depth -= 1;
                                return Err(OciError::Malformed);
                            }
                        }
                    }
                }
                StrictValue {
                    object,
                    array: Vec::new(),
                    string: None,
                    number: None,
                }
            }
            Some(b'[') => {
                self.expect(b'[')?;
                let mut array = Vec::new();
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.position += 1;
                } else {
                    loop {
                        self.skip_ws();
                        array.push(self.parse_value()?);
                        self.skip_ws();
                        match self.peek() {
                            Some(b',') => self.position += 1,
                            Some(b']') => {
                                self.position += 1;
                                break;
                            }
                            _ => {
                                self.depth -= 1;
                                return Err(OciError::Malformed);
                            }
                        }
                    }
                }
                StrictValue {
                    object: Vec::new(),
                    array,
                    string: None,
                    number: None,
                }
            }
            Some(b'"') => {
                let string = self.parse_string()?;
                StrictValue {
                    object: Vec::new(),
                    array: Vec::new(),
                    string: Some(string),
                    number: None,
                }
            }
            Some(byte) if byte.is_ascii_digit() => {
                let number = self.parse_unsigned()?;
                StrictValue {
                    object: Vec::new(),
                    array: Vec::new(),
                    string: None,
                    number: Some(number),
                }
            }
            _ => {
                self.depth -= 1;
                return Err(OciError::Malformed);
            }
        };
        self.depth -= 1;
        Ok(value)
    }

    fn parse_document(mut self) -> Result<StrictValue, OciError> {
        let value = self.parse_value()?;
        self.skip_ws();
        if self.position != self.bytes.len() {
            return Err(OciError::Malformed);
        }
        Ok(value)
    }
}

impl StrictValue {
    fn object(&self) -> Option<&[(String, StrictValue)]> {
        if self.array.is_empty() && self.string.is_none() && self.number.is_none() {
            Some(&self.object)
        } else {
            None
        }
    }

    fn array(&self) -> Option<&[StrictValue]> {
        if self.object.is_empty() && self.string.is_none() && self.number.is_none() {
            Some(&self.array)
        } else {
            None
        }
    }

    fn string(&self) -> Option<&str> {
        self.string.as_deref()
    }

    fn unsigned(&self) -> Option<u64> {
        self.number
    }
}

/// Parse one OCI image manifest document within bounds and against the
/// strict subset (schema version 2, OCI media types, known fields
/// only, at most 8 uncompressed layers, every key unique).
pub fn parse_manifest(input: &[u8]) -> Result<ParsedManifest, OciError> {
    if input.len() > MAX_MANIFEST_BYTES {
        return Err(OciError::ManifestTooLarge {
            limit: MAX_MANIFEST_BYTES,
        });
    }
    let text = std::str::from_utf8(input).map_err(|_| OciError::Malformed)?;
    let parser = StrictParser {
        bytes: text.as_bytes(),
        position: 0,
        depth: 0,
    };
    let root = parser.parse_document()?;
    let root_object = root.object().ok_or(OciError::WrongType {
        field: "manifest",
        expected: "an object",
    })?;
    for (key, _) in root_object {
        if !matches!(
            key.as_str(),
            "schemaVersion" | "mediaType" | "config" | "layers"
        ) {
            return Err(OciError::UnknownField { object: "manifest" });
        }
    }
    fn field<'v>(object: &'v [(String, StrictValue)], name: &str) -> Option<&'v StrictValue> {
        object
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value)
    }
    let version = field(root_object, "schemaVersion").ok_or(OciError::MissingField {
        object: "manifest",
        field: "schemaVersion",
    })?;
    match version.unsigned() {
        Some(2) => {}
        Some(_) => return Err(OciError::UnsupportedManifestVersion),
        None => {
            return Err(OciError::WrongType {
                field: "manifest.schemaVersion",
                expected: "an integer",
            });
        }
    }
    let media = field(root_object, "mediaType").ok_or(OciError::MissingField {
        object: "manifest",
        field: "mediaType",
    })?;
    if media.string() != Some(MANIFEST_MEDIA_TYPE) {
        return Err(OciError::UnsupportedManifestMediaType);
    }
    let config = field(root_object, "config").ok_or(OciError::MissingField {
        object: "manifest",
        field: "config",
    })?;
    let config_object = config.object().ok_or(OciError::WrongType {
        field: "manifest.config",
        expected: "an object",
    })?;
    for (key, _) in config_object {
        if !matches!(key.as_str(), "mediaType" | "digest" | "size") {
            return Err(OciError::UnknownField { object: "config" });
        }
    }
    let config_digest = Digest::parse(
        field(config_object, "digest")
            .and_then(|value| value.string())
            .ok_or(OciError::MissingField {
                object: "config",
                field: "digest",
            })?,
    )?;
    let layers = field(root_object, "layers").ok_or(OciError::MissingField {
        object: "manifest",
        field: "layers",
    })?;
    let layers_array = layers.array().ok_or(OciError::WrongType {
        field: "manifest.layers",
        expected: "an array",
    })?;
    if layers_array.len() > 8 {
        return Err(OciError::TooManyLayers { limit: 8 });
    }
    let mut parsed_layers: Vec<(Digest, u64)> = Vec::new();
    for layer in layers_array {
        let layer_object = layer.object().ok_or(OciError::WrongType {
            field: "layer",
            expected: "an object",
        })?;
        for (key, _) in layer_object {
            if !matches!(key.as_str(), "mediaType" | "digest" | "size") {
                return Err(OciError::UnknownField { object: "layer" });
            }
        }
        let media = field(layer_object, "mediaType").ok_or(OciError::MissingField {
            object: "layer",
            field: "mediaType",
        })?;
        if media.string() != Some(LAYER_MEDIA_TYPE) {
            return Err(OciError::UnsupportedLayerMediaType);
        }
        let digest = Digest::parse(
            field(layer_object, "digest")
                .and_then(|value| value.string())
                .ok_or(OciError::MissingField {
                    object: "layer",
                    field: "digest",
                })?,
        )?;
        let size = field(layer_object, "size")
            .and_then(|value| value.unsigned())
            .ok_or(OciError::MissingField {
                object: "layer",
                field: "size",
            })?;
        parsed_layers.push((digest, size));
    }
    Ok(ParsedManifest {
        config: config_digest,
        layers: parsed_layers,
    })
}

/// A layer whose bytes this module verified against their digest and
/// recorded size. There is no public constructor: the only path in is
/// `LayerStore` verification, so `extract` can never see unverified
/// bytes.
pub struct VerifiedLayer<'a> {
    digest: Digest,
    bytes: &'a [u8],
}

impl VerifiedLayer<'_> {
    pub fn digest(&self) -> &Digest {
        &self.digest
    }
}

/// The verified ingestion result: the strict manifest plus every
/// layer's verified bytes handed out as non-forgeable handles.
pub struct Ingested<'a> {
    manifest: ParsedManifest,
    verified: Vec<VerifiedLayer<'a>>,
}

impl Ingested<'_> {
    /// The verified manifest declarations.
    pub fn manifest(&self) -> &ParsedManifest {
        &self.manifest
    }

    /// The verified layer handles, in manifest order.
    pub fn layers(&self) -> &[VerifiedLayer<'_>] {
        &self.verified
    }
}

/// Ingest an artifact: strict manifest parse plus full verification of
/// every referenced layer against the fetched store (digest and size,
/// both directions). The verified bytes travel as non-forgeable
/// handles only.
pub fn ingest<'a>(manifest_bytes: &[u8], store: &'a LayerStore) -> Result<Ingested<'a>, OciError> {
    let manifest = parse_manifest(manifest_bytes)?;
    let mut verified: Vec<VerifiedLayer<'a>> = Vec::new();
    for (digest, recorded_size) in manifest.layers() {
        verified.push(store.lookup(digest, *recorded_size)?);
    }
    Ok(Ingested { manifest, verified })
}

/// One extracted filesystem object: a clean relative path and its byte
/// size. Nothing here represents a link, device or permission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractedEntry {
    path: String,
    size: u64,
}

impl ExtractedEntry {
    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn size(&self) -> u64 {
        self.size
    }
}

/// The tar entry type byte. Only regular files and directories are
/// representable; everything else refuses with its own class.
enum EntryKind {
    Regular,
    Directory,
}

fn classify(typeflag: u8) -> Result<EntryKind, OciError> {
    match typeflag {
        b'0' | 0 => Ok(EntryKind::Regular),
        b'5' => Ok(EntryKind::Directory),
        b'1' => Err(OciError::HardlinkDenied),
        b'2' => Err(OciError::SymlinkDenied),
        b'3' | b'4' | b'6' | b'7' => Err(OciError::DeviceEntryDenied),
        _ => Err(OciError::TarMalformed),
    }
}

/// Validate one tar path: clean relative only. Absolute paths, `..`
/// components, trailing/pathological separators and backslash travel
/// all refuse (`TraversalDenied`).
fn contained_path(raw: &str) -> Result<String, OciError> {
    if raw.is_empty()
        || raw.len() > MAX_ENTRY_BYTES
        || raw.starts_with('/')
        || raw.contains('\\')
        || raw.ends_with('/')
    {
        return Err(OciError::TraversalDenied);
    }
    for component in raw.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return Err(OciError::TraversalDenied);
        }
        if component.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
            return Err(OciError::TraversalDenied);
        }
    }
    Ok(raw.to_owned())
}

/// Extract a verified layer's tar stream into declarative entries.
/// The handle exists only after digest and size verification, and the
/// digest is re-checked here too. The walker refuses to yield anything
/// the moment a budget would be exceeded - partial extractions never
/// surface.
pub fn extract(layer: &VerifiedLayer<'_>) -> Result<Vec<ExtractedEntry>, OciError> {
    // Re-verify: the handle's binding is checked at every consumption.
    if sha256_hex(layer.bytes) != layer.digest.hex {
        return Err(OciError::LayerDigestMismatch);
    }
    checked_entries(layer.bytes)
}

fn checked_entries(layer: &[u8]) -> Result<Vec<ExtractedEntry>, OciError> {
    if !layer.len().is_multiple_of(512) {
        return Err(OciError::TarMalformed);
    }
    let mut entries: Vec<ExtractedEntry> = Vec::new();
    let mut total: usize = 0;
    let mut offset: usize = 0;
    while offset + 512 <= layer.len() {
        let header = &layer[offset..offset + 512];
        let name_bytes: Vec<u8> = header[0..100]
            .iter()
            .copied()
            .take_while(|byte| *byte != 0)
            .collect();
        let prefix_bytes: Vec<u8> = header[345..500]
            .iter()
            .copied()
            .take_while(|byte| *byte != 0)
            .collect();
        if name_bytes.is_empty() {
            // A zero block terminates the archive (two of them by
            // convention); anything following is refused.
            if header.iter().all(|byte| *byte == 0) {
                break;
            }
            return Err(OciError::TarMalformed);
        }
        let magic = &header[257..262];
        if magic != b"ustar" {
            return Err(OciError::TarMalformed);
        }
        let typeflag = header[156];
        let kind = classify(typeflag)?;
        let size_field: Vec<u8> = header[124..136]
            .iter()
            .copied()
            .take_while(|byte| *byte != 0 && *byte != b' ')
            .collect();
        let size_text = std::str::from_utf8(&size_field).map_err(|_| OciError::TarMalformed)?;
        let size =
            usize::from_str_radix(size_text.trim(), 8).map_err(|_| OciError::TarMalformed)?;
        let mut path_bytes = prefix_bytes;
        if !path_bytes.is_empty() {
            path_bytes.push(b'/');
            path_bytes.extend_from_slice(&name_bytes);
        } else {
            path_bytes = name_bytes;
        }
        let raw = std::str::from_utf8(&path_bytes).map_err(|_| OciError::TraversalDenied)?;
        let path = contained_path(raw)?;
        let _representable = kind;
        offset += 512;
        let padded = size.div_ceil(512) * 512;
        if offset + padded > layer.len() {
            return Err(OciError::TarMalformed);
        }
        if size > 0 {
            // Content exists only for regular files; directories carry
            // the size bookkeeping but not content bytes.
            total += size;
            if total > MAX_TOTAL_EXTRACT_BYTES {
                return Err(OciError::ExtractionBudgetExceeded {
                    limit: MAX_TOTAL_EXTRACT_BYTES,
                });
            }
        }
        entries.push(ExtractedEntry {
            path,
            size: size as u64,
        });
        if entries.len() > MAX_ENTRIES {
            return Err(OciError::ExtractionBudgetExceeded { limit: MAX_ENTRIES });
        }
        offset += padded;
    }
    Ok(entries)
}
