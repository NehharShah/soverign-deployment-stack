#![forbid(unsafe_code)]
//! Acceptance tests for issue #50: OCI digest ingestion — digest-only
//! references (tag drift refused), digest and size verified both ways,
//! strict manifests, and extraction containment: traversal, symlinks,
//! hardlinks, device entries and decompression bombs all denied.

use sovereign::oci::{Digest, LayerStore, MAX_ENTRIES, OciError, extract, ingest, parse_manifest};

fn tar_header(name: &str, typeflag: u8, size: usize) -> Vec<u8> {
    let mut header = vec![0u8; 512];
    let name_bytes = name.as_bytes();
    header[0..name_bytes.len()].copy_from_slice(name_bytes);
    let size_field = format!("{:011o}\0", size);
    header[124..124 + size_field.len()].copy_from_slice(size_field.as_bytes());
    header[156] = typeflag;
    header[257..262].copy_from_slice(b"ustar");
    header
}

fn tar_archive(entries: &[(&str, u8, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, typeflag, content) in entries {
        out.extend_from_slice(&tar_header(name, *typeflag, content.len()));
        let padded = content.len().div_ceil(512) * 512;
        out.extend_from_slice(content);
        out.extend(std::iter::repeat_n(0u8, padded - content.len()));
    }
    out.extend_from_slice(&[0u8; 1024]);
    out
}

fn manifest_json(layer_digest: &str, layer_size: u64) -> Vec<u8> {
    format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json",
        "config":{{"mediaType":"application/vnd.oci.image.config.v1+json",
        "digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","size":7}},
        "layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar",
        "digest":"{layer_digest}","size":{layer_size}}}]}}"#,
    )
    .into_bytes()
}

fn sha256_of(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("sha256:{:x}", Sha256::digest(bytes))
}

// ---------------------------------------------------------------------------
// Digest-only references: tag drift and non-canonical digests refuse.
// ---------------------------------------------------------------------------

#[test]
fn mutable_references_and_noncanonical_digests_refuse() {
    for reference in [
        "latest",
        "registry.example/app:v1",
        "registry.example/app",
        "",
        "sha256:",
        "sha256:ABCDEF0000000000000000000000000000000000000000000000000000000000",
        "sha512:1111111111111111111111111111111111111111111111111111111111111111",
        "sha256:short",
        "md5:1111111111111111111111111111111111111111111111111111111111111111",
    ] {
        assert!(
            Digest::parse(reference).is_err(),
            "reference {reference:?} must refuse"
        );
        let mut store = LayerStore::default();
        assert!(
            store.insert(reference, b"bytes").is_err(),
            "store insert with {reference:?} must refuse"
        );
    }
    // A well-formed digest parses and carries its canonical form.
    let digest = Digest::parse(sha256_of(b"content")).expect("canonical");
    assert_eq!(
        digest.digest_string(),
        sha256_of(b"content"),
        "digest round-trips canonically"
    );
}

// ---------------------------------------------------------------------------
// Digest and size verified both ways; re-verified at read time.
// ---------------------------------------------------------------------------

#[test]
fn layer_digest_and_size_verified_both_directions() {
    let layer = tar_archive(&[("bin/app", b'0', b"ELF")]);
    let digest = sha256_of(&layer);
    // Store-side: a flipped byte under the same digest refuses.
    let mut flipped = layer.clone();
    flipped[600] ^= 0xff;
    let mut store = LayerStore::default();
    assert_eq!(
        store.insert(&digest, &flipped),
        Err(OciError::LayerDigestMismatch)
    );
    // The honest insert succeeds; the manifest's recorded size must then
    // match exactly.
    store.insert(&digest, &layer).expect("honest insert");
    let good_manifest = manifest_json(&digest, layer.len() as u64);
    ingest(&good_manifest, &store).expect("consistent ingestion");
    // Size mismatch in the manifest: refused even though the digest matches.
    let lying_manifest = manifest_json(&digest, (layer.len() + 1) as u64);
    assert_eq!(
        ingest(&lying_manifest, &store),
        Err(OciError::LayerSizeMismatch)
    );
    // A never-fetched layer: refused.
    let ghost_digest = sha256_of(b"never fetched");
    let ghost_manifest = manifest_json(&ghost_digest, 10);
    assert_eq!(ingest(&ghost_manifest, &store), Err(OciError::MissingLayer));
}

// ---------------------------------------------------------------------------
// Strict manifest: version, media type, unknown fields, bounds.
// ---------------------------------------------------------------------------

#[test]
fn strict_manifest_refuses_unsupported_shapes() {
    let base = manifest_json(&sha256_of(b"x"), 1);
    parse_manifest(&base).expect("well-formed manifest");
    // Unknown fields refuse (manifest, config and layer scopes).
    let smuggled = String::from_utf8(base.clone())
        .unwrap()
        .replace("\"schemaVersion\"", "\"smuggled\":true,\"schemaVersion\"");
    assert_eq!(
        parse_manifest(smuggled.as_bytes()),
        Err(OciError::UnknownField { object: "manifest" })
    );
    // Wrong schema version.
    let v1 = String::from_utf8(base.clone())
        .unwrap()
        .replace("\"schemaVersion\":2", "\"schemaVersion\":1");
    assert_eq!(
        parse_manifest(v1.as_bytes()),
        Err(OciError::UnsupportedManifestVersion)
    );
    // Wrong manifest media type.
    let docker = String::from_utf8(base.clone()).unwrap().replace(
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    );
    assert_eq!(
        parse_manifest(docker.as_bytes()),
        Err(OciError::UnsupportedManifestMediaType)
    );
    // Over the manifest size bound.
    let big = manifest_json(&sha256_of(b"x"), 1);
    let padded = [big.as_slice(), &vec![b' '; 17 * 1024]].concat();
    assert_eq!(
        parse_manifest(&padded),
        Err(OciError::ManifestTooLarge { limit: 16 * 1024 })
    );
}

// ---------------------------------------------------------------------------
// Extraction containment: traversal, specials, budgets.
// ---------------------------------------------------------------------------

#[test]
fn tar_traversal_and_special_entries_refuse() {
    let cases: Vec<(&str, u8, OciError)> = vec![
        ("../../../etc/passwd", b'0', OciError::TraversalDenied),
        ("/etc/passwd", b'0', OciError::TraversalDenied),
        ("srv/../etc/passwd", b'0', OciError::TraversalDenied),
        ("bin//sh", b'0', OciError::TraversalDenied),
        ("bin/./sh", b'0', OciError::TraversalDenied),
        ("back\\slash", b'0', OciError::TraversalDenied),
        ("link", b'2', OciError::SymlinkDenied),
        ("same", b'1', OciError::HardlinkDenied),
        ("dev/zero", b'3', OciError::DeviceEntryDenied),
        ("dev/sda", b'4', OciError::DeviceEntryDenied),
        ("run/sock", b'6', OciError::DeviceEntryDenied),
        ("pipe", b'7', OciError::DeviceEntryDenied),
        ("unknown-type", b'z', OciError::TarMalformed),
        ("sneak/..", b'0', OciError::TraversalDenied),
    ];
    for (name, typeflag, expected) in cases {
        let archive = tar_archive(&[(name, typeflag, &[])]);
        assert_eq!(extract(&archive), Err(expected), "for {name:?}");
    }
}

#[test]
fn clean_tar_extracts_and_reports_entries() {
    let archive = tar_archive(&[
        ("bin", b'5', &[]),
        ("etc/config", b'0', b"content"),
        ("bin/app", b'0', &[0u8; 700]),
    ]);
    let entries = extract(&archive).expect("clean extraction");
    let reported: Vec<(String, u64)> = entries
        .iter()
        .map(|entry| (entry.path().to_owned(), entry.size()))
        .collect();
    assert_eq!(
        reported,
        vec![
            ("bin".to_owned(), 0),
            ("etc/config".to_owned(), 7),
            ("bin/app".to_owned(), 700),
        ]
    );
    // Nothing here is writable to a host path: the return type carries
    // declarations only (no writer exist in this module).
}

#[test]
fn extraction_budgets_refuse_without_partial_output() {
    // Entry budget: 65 one-byte files refuse entire.
    let many: Vec<(&str, u8, &[u8])> = (0..MAX_ENTRIES + 1)
        .map(|index| {
            let name: &'static str = Box::leak(format!("f{index:04}").into_boxed_str());
            (name, b'0', &b"x"[..])
        })
        .collect();
    let archive = tar_archive(&many);
    assert_eq!(
        extract(&archive),
        Err(OciError::ExtractionBudgetExceeded { limit: MAX_ENTRIES })
    );
    // Byte budget: a single file larger than the total budget refuses.
    let archive = tar_archive(&[("big", b'0', &[0u8; 5 * 1024 * 1024])]);
    assert_eq!(
        extract(&archive),
        Err(OciError::ExtractionBudgetExceeded {
            limit: 4 * 1024 * 1024
        })
    );
}

// ---------------------------------------------------------------------------
// Decompression bombs: compressed media types refuse before any
// decompressor could run.
// ---------------------------------------------------------------------------

#[test]
fn compressed_layers_refuse_no_decompressor_ever_runs() {
    let base = String::from_utf8(manifest_json(&sha256_of(b"x"), 1)).unwrap();
    for media in [
        "application/vnd.oci.image.layer.v1.tar+gzip",
        "application/vnd.oci.image.layer.v1.tar+zstd",
        "application/vnd.docker.image.rootfs.diff.tar.gzip",
    ] {
        let document = base.replace(
            "application/vnd.oci.image.layer.v1.tar\"",
            &format!("{media}\""),
        );
        assert_eq!(
            parse_manifest(document.as_bytes()),
            Err(OciError::UnsupportedLayerMediaType),
            "for {media}"
        );
        // Even a multi-GB "gzip layer" in the store cannot run any
        // decompressor: the manifest refuses first.
        let mut store = LayerStore::default();
        store
            .insert(&sha256_of(b"deflate-lite"), b"deflate-lite")
            .expect("store accepts verified bytes");
        // Even a verified "gzip layer" in the store cannot run any
        // decompressor: the manifest refuses before lookup.
        if let Ok(manifest) = parse_manifest(document.as_bytes()) {
            let _ = manifest;
            panic!("a compressed layer manifest must refuse to parse");
        }
        assert_eq!(
            ingest(document.as_bytes(), &store),
            Err(OciError::UnsupportedLayerMediaType)
        );
    }
}
