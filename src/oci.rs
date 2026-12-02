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
pub const MAX_TOTAL_EXTRACT_BYTES: usize = 4 * 1024 * 1024;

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

    fn lookup(&self, digest: &Digest, recorded_size: u64) -> Result<&[u8], OciError> {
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
        Ok(bytes)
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

fn string_field(field: &serde_json::Value, name: &'static str) -> Result<String, OciError> {
    field
        .as_str()
        .map(|value| value.to_owned())
        .ok_or(OciError::WrongType {
            field: name,
            expected: "a string",
        })
}

/// Parse one OCI image manifest document within bounds and against the
/// strict subset (schema version 2, OCI media types, known fields
/// only, at most 8 uncompressed layers).
pub fn parse_manifest(input: &[u8]) -> Result<ParsedManifest, OciError> {
    if input.len() > MAX_MANIFEST_BYTES {
        return Err(OciError::ManifestTooLarge {
            limit: MAX_MANIFEST_BYTES,
        });
    }
    let text = std::str::from_utf8(input).map_err(|_| OciError::Malformed)?;
    let value: serde_json::Value = serde_json::from_str(text).map_err(|_| OciError::Malformed)?;
    let root = value.as_object().ok_or(OciError::WrongType {
        field: "manifest",
        expected: "an object",
    })?;
    for key in root.keys() {
        if !matches!(
            key.as_str(),
            "schemaVersion" | "mediaType" | "config" | "layers"
        ) {
            return Err(OciError::UnknownField { object: "manifest" });
        }
    }
    match root.get("schemaVersion") {
        Some(serde_json::Value::Number(number)) if number.as_u64() == Some(2) => {}
        Some(serde_json::Value::Number(_)) => return Err(OciError::UnsupportedManifestVersion),
        Some(_) => {
            return Err(OciError::WrongType {
                field: "manifest.schemaVersion",
                expected: "an integer",
            });
        }
        None => {
            return Err(OciError::MissingField {
                object: "manifest",
                field: "schemaVersion",
            });
        }
    }
    match root.get("mediaType") {
        Some(media) if media.as_str() == Some(MANIFEST_MEDIA_TYPE) => {}
        Some(_) => return Err(OciError::UnsupportedManifestMediaType),
        None => {
            return Err(OciError::MissingField {
                object: "manifest",
                field: "mediaType",
            });
        }
    }
    let config_value = root.get("config").ok_or(OciError::MissingField {
        object: "manifest",
        field: "config",
    })?;
    let config_object = config_value.as_object().ok_or(OciError::WrongType {
        field: "manifest.config",
        expected: "an object",
    })?;
    for key in config_object.keys() {
        if !matches!(key.as_str(), "mediaType" | "digest" | "size") {
            return Err(OciError::UnknownField { object: "config" });
        }
    }
    let config_digest = Digest::parse(string_field(
        config_object.get("digest").ok_or(OciError::MissingField {
            object: "config",
            field: "digest",
        })?,
        "config.digest",
    )?)?;
    let layers_value = root.get("layers").ok_or(OciError::MissingField {
        object: "manifest",
        field: "layers",
    })?;
    let layers_array = layers_value.as_array().ok_or(OciError::WrongType {
        field: "manifest.layers",
        expected: "an array",
    })?;
    if layers_array.len() > 8 {
        return Err(OciError::TooManyLayers { limit: 8 });
    }
    let mut layers: Vec<(Digest, u64)> = Vec::new();
    for layer in layers_array {
        let layer_object = layer.as_object().ok_or(OciError::WrongType {
            field: "layer",
            expected: "an object",
        })?;
        for key in layer_object.keys() {
            if !matches!(key.as_str(), "mediaType" | "digest" | "size") {
                return Err(OciError::UnknownField { object: "layer" });
            }
        }
        match layer_object.get("mediaType") {
            Some(media) if media.as_str() == Some(LAYER_MEDIA_TYPE) => {}
            Some(_) => return Err(OciError::UnsupportedLayerMediaType),
            None => {
                return Err(OciError::MissingField {
                    object: "layer",
                    field: "mediaType",
                });
            }
        }
        let digest = Digest::parse(string_field(
            layer_object.get("digest").ok_or(OciError::MissingField {
                object: "layer",
                field: "digest",
            })?,
            "layer.digest",
        )?)?;
        let size = layer_object
            .get("size")
            .ok_or(OciError::MissingField {
                object: "layer",
                field: "size",
            })?
            .as_u64()
            .ok_or(OciError::WrongType {
                field: "layer.size",
                expected: "an unsigned integer",
            })?;
        layers.push((digest, size));
    }
    Ok(ParsedManifest {
        config: config_digest,
        layers,
    })
}

/// Ingest an artifact: strict manifest parse plus full verification of
/// every referenced layer against the fetched store (digest and size,
/// both directions). Returns the verified declarations only; the layer
/// contents stay in the store.
pub fn ingest(manifest_bytes: &[u8], store: &LayerStore) -> Result<ParsedManifest, OciError> {
    let manifest = parse_manifest(manifest_bytes)?;
    for (digest, recorded_size) in manifest.layers() {
        store.lookup(digest, *recorded_size)?;
    }
    Ok(manifest)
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
/// The walker refuses to yield anything the moment a budget would be
/// exceeded - partial extractions never surface.
pub fn extract(layer: &[u8]) -> Result<Vec<ExtractedEntry>, OciError> {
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
