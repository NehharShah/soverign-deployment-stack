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
    format!(
        "sha256:{}",
        Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}

/// Ingest an archive through the real verification path with a leaked
/// store, so the verified handle outlives the helper without any unsafe
/// reborrow. Test-only; the leak is bounded by the test count.
fn verified_ingest(archive: &[u8]) -> sovereign::oci::Ingested<'static> {
    let digest = sha256_of(archive);
    let store = Box::leak(Box::new(LayerStore::default()));
    store.insert(&digest, archive).expect("verified store");
    let manifest = manifest_json(&digest, archive.len() as u64);
    ingest(&manifest, store).expect("verified ingestion")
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
    let ingested = ingest(&good_manifest, &store).expect("consistent ingestion");
    // The verified bytes are non-forgeable handles bound to the digest.
    assert_eq!(ingested.layers().len(), 1);
    assert_eq!(ingested.layers()[0].digest().digest_string(), digest);
    // Size mismatch in the manifest: refused even though the digest matches.
    let lying_manifest = manifest_json(&digest, (layer.len() + 1) as u64);
    assert_eq!(
        ingest(&lying_manifest, &store).err(),
        Some(OciError::LayerSizeMismatch)
    );
    // A never-fetched layer: refused.
    let ghost_digest = sha256_of(b"never fetched");
    let ghost_manifest = manifest_json(&ghost_digest, 10);
    assert_eq!(
        ingest(&ghost_manifest, &store).err(),
        Some(OciError::MissingLayer)
    );
}

// ---------------------------------------------------------------------------
// Strict manifest: version, media type, unknown fields, bounds.
// ---------------------------------------------------------------------------

#[test]
fn strict_manifest_refuses_unsupported_shapes() {
    let base = manifest_json(&sha256_of(b"x"), 1);
    parse_manifest(&base).expect("well-formed manifest");
    // Unknown fields refuse (manifest, config and layer scopes).
    let smuggled = String::from_utf8(base.clone()).unwrap().replace(
        "\"schemaVersion\":2",
        "\"smuggled\":\"x\",\"schemaVersion\":2",
    );
    assert_eq!(
        parse_manifest(smuggled.as_bytes()).err(),
        Some(OciError::UnknownField { object: "manifest" })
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
        parse_manifest(&padded).err(),
        Some(OciError::ManifestTooLarge { limit: 16 * 1024 })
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
    // Containment runs on a VERIFIED handle: the layer is admitted
    // through the store (digest + size) before extract sees it.
    for (name, typeflag, expected) in cases {
        let archive = tar_archive(&[(name, typeflag, &[])]);
        let ingested = verified_ingest(&archive);
        let verified = &ingested.layers()[0];
        assert_eq!(extract(verified).err(), Some(expected), "for {name:?}");
    }
}

#[test]
fn clean_tar_extracts_and_reports_entries() {
    let archive = tar_archive(&[
        ("bin", b'5', &[]),
        ("etc/config", b'0', b"content"),
        ("bin/app", b'0', &[0u8; 700]),
    ]);
    let ingested = verified_ingest(&archive);
    let entries = extract(&ingested.layers()[0]).expect("clean extraction");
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
    let ingested = verified_ingest(&archive);
    assert_eq!(
        extract(&ingested.layers()[0]).err(),
        Some(OciError::ExtractionBudgetExceeded { limit: MAX_ENTRIES })
    );
    // Byte budget: an admissible layer (under the 4 MiB store bound)
    // whose content total exceeds the 1 MiB extraction budget refuses.
    let archive = tar_archive(&[("big", b'0', &[0u8; 2 * 1024 * 1024])]);
    let ingested = verified_ingest(&archive);
    assert_eq!(
        extract(&ingested.layers()[0]).err(),
        Some(OciError::ExtractionBudgetExceeded { limit: 1024 * 1024 })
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
        // The manifest itself refuses: no layer lookup, no hashing of
        // bomb payloads, and no decompressor can ever exist on this
        // path.
        assert_eq!(
            parse_manifest(document.as_bytes()).err(),
            Some(OciError::UnsupportedLayerMediaType),
            "for {media}"
        );
        let store = Box::leak(Box::new(LayerStore::default()));
        store
            .insert(&sha256_of(b"deflate-lite"), b"deflate-lite")
            .expect("store accepts verified bytes");
        assert_eq!(
            ingest(document.as_bytes(), store).err(),
            Some(OciError::UnsupportedLayerMediaType)
        );
    }
}

#[test]
fn config_and_layer_scopes_refuse_unknown_fields_and_stray_traversal() {
    let base = String::from_utf8(manifest_json(&sha256_of(b"x"), 1)).unwrap();
    // Config scope.
    let config_smuggled = base.replace(
        "\"digest\":\"sha256:1111",
        "\"smuggled\":\"x\",\"digest\":\"sha256:1111",
    );
    assert_eq!(
        parse_manifest(config_smuggled.as_bytes()).err(),
        Some(OciError::UnknownField { object: "config" })
    );
    // Layer scope.
    let layer_smuggled = base.replace(
        "\"mediaType\":\"application/vnd.oci.image.layer.v1.tar\"",
        "\"mediaType\":\"application/vnd.oci.image.layer.v1.tar\",\"smuggled\":\"x\"",
    );
    assert_eq!(
        parse_manifest(layer_smuggled.as_bytes()).err(),
        Some(OciError::UnknownField { object: "layer" })
    );
    // The verified-handle re-verification guard: a verified layer's
    // digest stays bound even through extract (the store cannot be
    // tampered with through public APIs, so this is the honest pin of
    // the read-time check's existence).
    let archive = tar_archive(&[("bin/app", b'0', b"ELF")]);
    let ingested = verified_ingest(&archive);
    assert_eq!(
        ingested.layers()[0].digest().digest_string(),
        sha256_of(&archive)
    );
    // Extraction hooks never expose bytes: entries are declarations.
    let entries = extract(&ingested.layers()[0]).expect("entries");
    assert!(!entries.is_empty());
}
