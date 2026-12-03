#![forbid(unsafe_code)]
//! Acceptance tests for issue #57: build orchestration over the
//! existing OCI pipeline — digest/SBOM/provenance links retained on the
//! output artifact, build scripts that cannot grant runtime authority
//! and cannot inject builder credentials into the output.

use sovereign::buildorch::{
    BuildError, BuildRecord, BuildScript, BuilderIdentity, DECLARED_STATUS,
};
use sovereign::oci::Digest;
use sovereign::provenance::{Material, ProvenancePolicy, ProvenanceRecord, evaluate};
use sovereign::sbom::{ScanRecord, Scanner, parse_sbom};

const ARTIFACT: &str = "sha256:3a1f00c2a5b32249abd43ad2bb2b77a1c9054b1d5d0e2a41b7f8ee7cbbdb0e11";
const OTHER: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
const BASE: &str = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const BUILDER: &str = "https://github.com/actions/runner/of/acme/release";
const MATERIAL_DIGEST: &str =
    "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn digest(value: &str) -> Digest {
    Digest::parse(value).expect("digest")
}

fn script() -> BuildScript {
    BuildScript::script(
        digest(BASE),
        "make image",
        vec![
            ("toolchain".to_owned(), digest(MATERIAL_DIGEST)),
            ("sbom".to_owned(), digest(OTHER)),
        ],
        &["vault://secrets/payments".to_owned()],
    )
    .expect("script")
}

fn sbom_link(for_digest: &Digest) -> ScanRecord {
    let document = parse_sbom(
        r#"{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT",
            "name":"payments-image","creationInfo":{"created":"2026-12-02T00:00:00Z",
            "creators":["Tool: syft-1.18.0"]},"packages":[{"name":"openssl",
            "SPDXID":"SPDXRef-Pkg-a","versionInfo":"1.2.3",
            "downloadLocation":"NOASSERTION","checksums":[{"algorithm":"SHA256",
            "checksumValue":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}]}"#
            .as_bytes(),
    )
    .expect("SBOM");
    let scanner = Scanner::new("syft", "1.18.0").expect("scanner");
    ScanRecord::record(&document, for_digest, for_digest, &scanner).expect("scan record")
}

fn provenance_link(for_digest: &Digest, builder: &str) -> ProvenanceRecord {
    let statement = format!(
        r#"{{"_type":"https://in-toto.io/Statement/v1",
        "subject":[{{"name":"registry/acme/payments","digest":{{"sha256":"{}"}}}}],
        "predicateType":"https://slsa.dev/provenance/v1",
        "predicate":{{"builder":{{"id":"{builder}"}},
        "buildDefinition":{{"buildType":"https://acme.example/build/v1",
        "externalParameters":{{"tag":"v1"}},
        "resolvedDependencies":[{{"uri":"pkg:acme/toolchain",
        "digest":{{"sha256":"{}"}}}}]}}}}}}"#,
        for_digest.digest_string().trim_start_matches("sha256:"),
        MATERIAL_DIGEST.trim_start_matches("sha256:"),
    );
    let policy = ProvenancePolicy::new(
        BUILDER,
        for_digest.clone(),
        vec![Material::new("pkg:acme/toolchain", digest(MATERIAL_DIGEST)).expect("material")],
    )
    .expect("policy");
    evaluate(statement.as_bytes(), &policy).expect("provenance evaluation")
}

fn linked_record() -> BuildRecord {
    let mut record = BuildRecord::open(
        digest(ARTIFACT),
        script(),
        BuilderIdentity::new(BUILDER).expect("builder"),
    );
    record
        .attach_sbom(sbom_link(&digest(ARTIFACT)))
        .expect("sbom link");
    record
        .attach_provenance(provenance_link(&digest(ARTIFACT), BUILDER))
        .expect("provenance link");
    record
}

// ---------------------------------------------------------------------------
// The happy pipeline: links retained, one digest across all of them.
// ---------------------------------------------------------------------------

#[test]
fn the_pipeline_retains_digest_sbom_and_provenance_links() {
    let record = linked_record();
    // The record is about ONE artifact digest; both links name it.
    assert_eq!(record.artifact().digest_string(), ARTIFACT);
    let sbom = record.sbom().expect("sbom link");
    assert_eq!(sbom.artifact().digest_string(), ARTIFACT);
    let provenance = record.provenance().expect("provenance link");
    assert_eq!(provenance.digest().digest_string(), ARTIFACT);
    assert!(record.missing_links().is_empty());
    // The script surfaced as its digest, not its text.
    assert_eq!(
        record.script().script_digest().digest_string().len(),
        "sha256:".len() + 64
    );
    // Publish: the honest DECLARED evidence set.
    let published = record.publish().expect("publish");
    assert_eq!(published.artifact().digest_string(), ARTIFACT);
    assert_eq!(published.builder_id(), BUILDER);
    assert_eq!(
        published.coverage(),
        "artifact-digest-sbom-provenance-retained-runs-not-claimed"
    );
    let [sbom_line, provenance_line] = published.link_lines();
    assert_eq!(sbom_line, "link[sbom]: scanner=syft/1.18.0 packages=1");
    assert_eq!(
        provenance_line,
        "link[provenance]: builder=https://github.com/actions/runner/of/acme/release materials=1"
    );
    let record_line = linked_record().run_record();
    assert!(record_line.starts_with("status: DECLARED\n"));
    assert_eq!(
        record_line.lines().next().expect("first line"),
        format!("status: {DECLARED_STATUS}")
    );
}

// ---------------------------------------------------------------------------
// Cross-artifact laundering refuses at link time.
// ---------------------------------------------------------------------------

#[test]
fn a_link_from_another_artifact_refuses() {
    let mut record = BuildRecord::open(
        digest(ARTIFACT),
        script(),
        BuilderIdentity::new(BUILDER).expect("builder"),
    );
    // The SBOM inventoried a DIFFERENT artifact than the record is
    // about: the unmatched-digest laundering case.
    assert_eq!(
        record.attach_sbom(sbom_link(&digest(OTHER))),
        Err(BuildError::DigestMismatch)
    );
    // The provenance attests a DIFFERENT subject digest.
    assert_eq!(
        record.attach_provenance(provenance_link(&digest(OTHER), BUILDER)),
        Err(BuildError::DigestMismatch)
    );
    // Nothing retained in either refusal's wake.
    assert_eq!(record.sbom(), None);
    assert_eq!(record.provenance(), None);
    assert_eq!(record.missing_links(), vec!["sbom", "provenance"]);
    // The honest record labels the gap plainly.
    let line = record.run_record();
    assert!(line.contains("link[sbom]: not-retained"));
    assert!(line.contains("link[provenance]: not-retained"));
    // Publishing with unretained links refuses.
    assert_eq!(record.publish(), Err(BuildError::MissingLinks));
}

// ---------------------------------------------------------------------------
// Builder credentials never exist in the spec or the output.
// ---------------------------------------------------------------------------

#[test]
fn credential_literals_refuse_at_spec_time() {
    // A literal credential value is NOT a reference: it refuses before
    // any record exists, so there is nothing for the output to hold.
    for literal in [
        "sk_live_51abc123",
        "hunter2",
        "vault:/secrets/payments", // a scheme needs "://"
        "KV_PASSWORD=hunter2",
        "",
    ] {
        assert_eq!(
            BuildScript::script(
                digest(BASE),
                "make image",
                Vec::new(),
                &[literal.to_owned()],
            ),
            Err(BuildError::CredentialLiteral),
            "literal {literal:?} must refuse"
        );
    }
    // A reference form is accepted.
    assert!(
        BuildScript::script(
            digest(BASE),
            "make image",
            Vec::new(),
            &["vault://secrets/payments".to_owned()],
        )
        .is_ok()
    );
    // And the output carries no credential surface: the record exposes
    // the script digest, the builder ID and the links — the secret
    // reference set is not part of any published field.
    let published = linked_record().publish().expect("publish");
    let leak_probe = format!(
        "{}{}{}",
        published.artifact().digest_string(),
        published.script_digest().digest_string(),
        published.builder_id()
    );
    assert!(!leak_probe.contains("vault://"));
    assert!(!published.link_lines()[0].contains("vault://"));
    assert!(!published.link_lines()[1].contains("vault://"));
    // The un-published record's free text stays bounded too: the
    // run record never contains the script text or any reference.
    let record_line = linked_record().run_record();
    assert!(!record_line.contains("make image"));
    assert!(!record_line.contains("vault://"));
    // Every published accessor is probed as well: the SBOM and
    // provenance links expose summaries only.
    let claimed = format!(
        "{}{}{}{}{:?}",
        published.sbom().scanner().name(),
        published.sbom().package_count(),
        published.provenance().builder_id(),
        published.provenance().coverage(),
        published.link_lines()
    );
    assert!(!claimed.contains("vault://"));
}

#[test]
fn the_script_digest_moves_on_every_spec_surface() {
    // Secrets-and-base-image changes move the digest too, not just the
    // input set (the fresh-review LOW): canonicality over the whole
    // serialization.
    let reference = BuildScript::script(
        digest(BASE),
        "make image",
        vec![("toolchain".to_owned(), digest(MATERIAL_DIGEST))],
        &["vault://secrets/payments".to_owned()],
    )
    .expect("reference script");
    let other_secret = BuildScript::script(
        digest(BASE),
        "make image",
        vec![("toolchain".to_owned(), digest(MATERIAL_DIGEST))],
        &["vault://secrets/other".to_owned()],
    )
    .expect("other secret");
    let other_base = BuildScript::script(
        digest(OTHER),
        "make image",
        vec![("toolchain".to_owned(), digest(MATERIAL_DIGEST))],
        &["vault://secrets/payments".to_owned()],
    )
    .expect("other base");
    let other_command =
        BuildScript::script(digest(BASE), "make test", vec![], &[]).expect("other command");
    assert_ne!(reference.script_digest(), other_secret.script_digest());
    assert_ne!(reference.script_digest(), other_base.script_digest());
    assert_ne!(reference.script_digest(), other_command.script_digest());
}

// ---------------------------------------------------------------------------
// Build scripts cannot grant runtime authority.
// ---------------------------------------------------------------------------

#[test]
fn authority_schemes_refuse_everywhere_in_the_spec() {
    // The scheme scan is case-insensitive (RFC 3986 schemes are
    // case-insensitive) and refuses leading-whitespace evasion:
    // the fresh-review MEDIUM.
    for authority_shape in [
        "grant://workload-a/full",
        "token://abc123",
        "GRANT://workload-a/full",
        "Grant://workload-a/full",
        " grant://workload-a",
        "\ttoken://abc123",
    ] {
        // As an input name.
        assert_eq!(
            BuildScript::script(
                digest(BASE),
                "make image",
                vec![(authority_shape.to_owned(), digest(BASE))],
                &[],
            ),
            Err(BuildError::UnsupportedAuthority),
        );
        // As a secret reference.
        assert_eq!(
            BuildScript::script(
                digest(BASE),
                "make image",
                Vec::new(),
                &[authority_shape.to_owned()],
            ),
            Err(BuildError::UnsupportedAuthority),
        );
    }
    // As the leading command shape (including evasive forms).
    for command in [
        "token://abc123 run",
        "TOKEN://abc123 run",
        " token://abc123 run",
        "GRANT://workload-a/full make",
    ] {
        assert_eq!(
            BuildScript::script(digest(BASE), command, Vec::new(), &[]),
            Err(BuildError::UnsupportedAuthority),
            "command {command:?} must refuse"
        );
    }
}

#[test]
fn secret_references_are_bounded_and_the_spec_is_bounded_at_the_edges() {
    use sovereign::buildorch::{MAX_INPUTS, MAX_SECRET_REF_BYTES, MAX_SECRET_REFS};
    // One reference over its byte cap refuses (digest-input inflation
    // is not a legitimate surface).
    let overlong = format!("vault://secrets/{}", "a".repeat(MAX_SECRET_REF_BYTES));
    assert_eq!(
        BuildScript::script(digest(BASE), "make image", Vec::new(), &[overlong]),
        Err(BuildError::Underspecified),
    );
    // The boundary itself is accepted.
    let at_boundary = format!(
        "vault://secrets/{}",
        "a".repeat(MAX_SECRET_REF_BYTES - "vault://secrets/".len())
    );
    assert!(BuildScript::script(digest(BASE), "make image", Vec::new(), &[at_boundary]).is_ok(),);
    // The other spec surfaces carry explicit bounds too.
    assert!(
        BuildScript::script(digest(BASE), "x".repeat(1025).as_str(), Vec::new(), &[]).is_err(),
        "command over MAX_COMMAND_BYTES must refuse"
    );
    assert!(
        BuildScript::script(
            digest(BASE),
            "make image",
            vec![("n".repeat(257), digest(BASE))],
            &[]
        )
        .is_err(),
        "input name over MAX_NAME_BYTES must refuse"
    );
    let many_inputs: Vec<(String, Digest)> = (0..=MAX_INPUTS)
        .map(|index| (format!("in-{index:03}"), digest(BASE)))
        .collect();
    assert!(
        BuildScript::script(digest(BASE), "make image", many_inputs, &[]).is_err(),
        "input count over MAX_INPUTS must refuse"
    );
    let many_refs: Vec<String> = (0..=MAX_SECRET_REFS)
        .map(|index| format!("vault://secrets/{index:02}"))
        .collect();
    assert!(
        BuildScript::script(digest(BASE), "make image", Vec::new(), &many_refs).is_err(),
        "reference count over MAX_SECRET_REFS must refuse"
    );
}

// ---------------------------------------------------------------------------
// Declared identity must agree with the provenance attestation.
// ---------------------------------------------------------------------------

#[test]
fn builder_identity_must_agree_with_the_provenance() {
    let mut record = BuildRecord::open(
        digest(ARTIFACT),
        script(),
        // Declares a different builder than the provenance attests.
        BuilderIdentity::new("https://evil.example/builder").expect("builder"),
    );
    record
        .attach_sbom(sbom_link(&digest(ARTIFACT)))
        .expect("sbom is by-digest only");
    assert_eq!(
        record.attach_provenance(provenance_link(&digest(ARTIFACT), BUILDER)),
        Err(BuildError::EvidenceMismatch)
    );
    assert_eq!(record.provenance(), None);
}

// ---------------------------------------------------------------------------
// Spec surface is strict and the script digest is stable over ordering.
// ---------------------------------------------------------------------------

#[test]
fn the_spec_is_strict_and_the_digest_is_canonical() {
    // Malformed names/values.
    assert!(
        BuildScript::script(
            digest(BASE),
            "make image",
            vec![(String::new(), digest(BASE))],
            &[]
        )
        .is_err(),
        "empty input name must refuse"
    );
    assert!(
        BuildScript::script(
            digest(BASE),
            "make image",
            vec![("name\u{7f}".to_owned(), digest(BASE))],
            &[],
        )
        .is_err(),
        "control character in the name must refuse"
    );
    assert!(
        BuildScript::script(digest(BASE), "", vec![], &[]).is_err(),
        "empty command must refuse"
    );
    assert!(
        BuildScript::script(digest(BASE), "make\nimage", vec![], &[],).is_err(),
        "a newlined command must refuse"
    );
    // Mutable tag reference as base image: structurally inexpressible.
    assert!(Digest::parse("latest").is_err());
    assert!(Digest::parse("registry/acme/payments:v1").is_err());
    // The script digest is stable across input ordering (canonical
    // serialization sorts).
    let one = BuildScript::script(
        digest(BASE),
        "make image",
        vec![
            ("toolchain".to_owned(), digest(MATERIAL_DIGEST)),
            ("sbom".to_owned(), digest(OTHER)),
        ],
        &["vault://secrets/payments".to_owned()],
    )
    .expect("script one");
    let two = BuildScript::script(
        digest(BASE),
        "make image",
        vec![
            ("sbom".to_owned(), digest(OTHER)),
            ("toolchain".to_owned(), digest(MATERIAL_DIGEST)),
        ],
        &["vault://secrets/payments".to_owned()],
    )
    .expect("script two");
    assert_eq!(one.script_digest(), two.script_digest());
    // Any actual script change moves the digest.
    let three = BuildScript::script(digest(BASE), "make image", vec![], &[]).expect("script three");
    assert_ne!(one.script_digest(), three.script_digest());
}
