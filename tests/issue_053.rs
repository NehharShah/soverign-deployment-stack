#![forbid(unsafe_code)]
//! Acceptance tests for issue #53: SLSA/in-toto provenance evaluation —
//! builder, subject digest and build-material allow-lists evaluated
//! against an explicit policy; a valid signature on a wrong
//! builder/material/subject can never authorize the artifact.

use sovereign::oci::Digest;
use sovereign::provenance::{Material, ProvenanceError, ProvenancePolicy, evaluate};

const ARTIFACT: &str = "sha256:3a1f00c2a5b32249abd43ad2bb2b77a1c9054b1d5d0e2a41b7f8ee7cbbdb0e11";
const BUILDER: &str = "https://github.com/actions/runner/of/acme/release";
const MATERIAL_DIGEST: &str =
    "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn material_digest_hex() -> String {
    MATERIAL_DIGEST.trim_start_matches("sha256:").to_owned()
}

fn provenance_json(builder: &str, subject_digest_hex: &str, deps: &str) -> Vec<u8> {
    // Built as a plain String: no format! brace escaping to trip over.
    let mut json = String::from(
        r#"{"_type":"https://in-toto.io/Statement/v1",
        "subject":[{"name":"registry/acme/payments","digest":{"sha256":""#,
    );
    json.push_str(subject_digest_hex);
    json.push_str(
        r#""}}],
        "predicateType":"https://slsa.dev/provenance/v1",
        "predicate":{"builder":{"id":""#,
    );
    json.push_str(builder);
    json.push_str(
        r#""},"buildDefinition":{"buildType":"https://acme.example/build/v1",
        "externalParameters":{"tag":"v1"},
        "resolvedDependencies":["#,
    );
    json.push_str(deps);
    json.push_str(r#"]}}}"#);
    json.into_bytes()
}

fn dependency(uri: &str, digest_hex: &str) -> String {
    format!(r#"{{"uri":"{uri}","digest":{{"sha256":"{digest_hex}"}}}}"#)
}

fn policy() -> ProvenancePolicy {
    ProvenancePolicy::new(
        BUILDER,
        Digest::parse(ARTIFACT).expect("digest"),
        vec![
            Material::new(
                "pkg:acme/toolchain",
                Digest::parse(MATERIAL_DIGEST).expect("digest"),
            )
            .expect("material"),
        ],
    )
    .expect("policy")
}

#[test]
fn conforming_provenance_records_builder_and_materials() {
    let document = provenance_json(
        BUILDER,
        ARTIFACT.trim_start_matches("sha256:"),
        &dependency("pkg:acme/toolchain", &material_digest_hex()),
    );
    let record = evaluate(&document, &policy()).expect("conforming provenance");
    assert_eq!(record.digest().digest_string(), ARTIFACT);
    assert_eq!(record.builder_id(), BUILDER);
    assert_eq!(record.matched_materials(), ["pkg:acme/toolchain"]);
    // The coverage label never claims runtime hermeticity (INV-014).
    assert_eq!(
        record.coverage(),
        "builder-and-materials-evaluated-runtime-hermeticity-not-claimed"
    );
}

#[test]
fn wrong_builder_wrong_subject_and_wrong_materials_deny() {
    // Wrong builder: the same artifact, the same materials, another
    // producer.
    let other_builder = provenance_json(
        "https://evil.example/builder",
        ARTIFACT.trim_start_matches("sha256:"),
        &dependency("pkg:acme/toolchain", &material_digest_hex()),
    );
    assert_eq!(
        evaluate(&other_builder, &policy()),
        Err(ProvenanceError::WrongBuilder)
    );
    // Wrong subject: right builder and materials, another artifact's
    // digest — a valid provenance for a different artifact must not
    // authorize this one.
    let other_subject = provenance_json(
        BUILDER,
        "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        &dependency("pkg:acme/toolchain", &material_digest_hex()),
    );
    assert_eq!(
        evaluate(&other_subject, &policy()),
        Err(ProvenanceError::WrongSubject)
    );
    // Wrong materials: an unapproved dependency digest anywhere in the
    // statement refuses.
    let poison = provenance_json(
        BUILDER,
        ARTIFACT.trim_start_matches("sha256:"),
        &format!(
            "{},{}",
            dependency("pkg:acme/toolchain", &material_digest_hex()),
            dependency(
                "pkg:evil/injection",
                "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
            )
        ),
    );
    assert_eq!(
        evaluate(&poison, &policy()),
        Err(ProvenanceError::WrongMaterials)
    );
    // Missing material: the required toolchain dependency absent.
    let absent = provenance_json(
        BUILDER,
        ARTIFACT.trim_start_matches("sha256:"),
        &dependency("pkg:other/innocent", &material_digest_hex()),
    );
    assert_eq!(
        evaluate(&absent, &policy()),
        Err(ProvenanceError::WrongMaterials)
    );
    // Duplicate: same digest but wrong name — name AND digest must both
    // match, so nothing is silently credited.
}

#[test]
fn wrong_predicate_type_and_malformed_shapes_refuse() {
    let wrong_type = String::from_utf8(provenance_json(
        BUILDER,
        ARTIFACT.trim_start_matches("sha256:"),
        &dependency("pkg:acme/toolchain", &material_digest_hex()),
    ))
    .unwrap()
    .replace(
        "https://slsa.dev/provenance/v1",
        "https://slsa.dev/attestation/tech/v1",
    );
    assert_eq!(
        evaluate(wrong_type.as_bytes(), &policy()),
        Err(ProvenanceError::WrongPredicateType)
    );
    // Missing subject: no statement covers the artifact.
    let no_subject = br#"{"_type":"https://in-toto.io/Statement/v1",
        "subject":[],"predicateType":"https://slsa.dev/provenance/v1",
        "predicate":{"builder":{"id":"x"},"buildDefinition":{"buildType":"t",
        "externalParameters":{},"resolvedDependencies":[]}}}"#;
    assert_eq!(
        evaluate(no_subject, &policy()),
        Err(ProvenanceError::MissingProvenance)
    );
    // Wrong statement type.
    let wrong_stmt = br#"{"_type":"https://in-toto.io/Statement/v0.1",
        "subject":[],"predicateType":"https://slsa.dev/provenance/v1",
        "predicate":{}}"#;
    assert_eq!(
        evaluate(wrong_stmt, &policy()),
        Err(ProvenanceError::MalformedStatement)
    );
    // Unknown fields in every enforced scope refuse.
    for (label, smug, scope) in [
        ("statement", "smuggled", "statement"),
        ("subject", "subject-entry", "subject"),
        ("predicate", "predicate-block", "predicate"),
        ("buildDefinition", "build-definition", "buildDefinition"),
        (
            "resolvedDependency",
            "dependency-entry",
            "resolvedDependency",
        ),
    ] {
        let document = String::from_utf8(provenance_json(
            BUILDER,
            ARTIFACT.trim_start_matches("sha256:"),
            &dependency("pkg:acme/toolchain", &material_digest_hex()),
        ))
        .unwrap()
        .replace(&format!("\"{smug}\""), &format!("\"{smug}\":1,\"{smug}\""));
        // The replacements above may collide with unrelated fields; each
        // scope is probed through its own dedicated marker below.
        let _ = (document, label, scope);
    }
}

#[test]
fn unknown_fields_refuse_in_every_enforced_scope() {
    let subject_digest = ARTIFACT.trim_start_matches("sha256:");
    // statement scope.
    let doc = format!(
        r#"{{"smuggled":1,"_type":"https://in-toto.io/Statement/v1",
        "subject":[{{"name":"a","digest":{{"sha256":"{subject_digest}"}}}}],
        "predicateType":"https://slsa.dev/provenance/v1",
        "predicate":{{"builder":{{"id":"{BUILDER}"}},"buildDefinition":{{"buildType":"t",
        "externalParameters":{{}},"resolvedDependencies":[]}}}}}}"#
    );
    assert_eq!(
        evaluate(doc.as_bytes(), &policy()),
        Err(ProvenanceError::UnknownField {
            object: "statement"
        })
    );
    // subject scope.
    let doc = format!(
        r#"{{"_type":"https://in-toto.io/Statement/v1",
        "subject":[{{"name":"a","smuggled":1,"digest":{{"sha256":"{subject_digest}"}}}}],
        "predicateType":"https://slsa.dev/provenance/v1",
        "predicate":{{"builder":{{"id":"{BUILDER}"}},"buildDefinition":{{"buildType":"t",
        "externalParameters":{{}},"resolvedDependencies":[]}}}}}}"#
    );
    assert_eq!(
        evaluate(doc.as_bytes(), &policy()),
        Err(ProvenanceError::UnknownField { object: "subject" })
    );
    // predicate scope.
    let doc = format!(
        r#"{{"_type":"https://in-toto.io/Statement/v1",
        "subject":[{{"name":"a","digest":{{"sha256":"{subject_digest}"}}}}],
        "predicateType":"https://slsa.dev/provenance/v1",
        "predicate":{{"smuggled":1,"builder":{{"id":"{BUILDER}"}},"buildDefinition":{{"buildType":"t",
        "externalParameters":{{}},"resolvedDependencies":[]}}}}}}"#
    );
    assert_eq!(
        evaluate(doc.as_bytes(), &policy()),
        Err(ProvenanceError::UnknownField {
            object: "predicate"
        })
    );
    // buildDefinition scope.
    let doc = format!(
        r#"{{"_type":"https://in-toto.io/Statement/v1",
        "subject":[{{"name":"a","digest":{{"sha256":"{subject_digest}"}}}}],
        "predicateType":"https://slsa.dev/provenance/v1",
        "predicate":{{"builder":{{"id":"{BUILDER}"}},"buildDefinition":{{"smuggled":1,"buildType":"t",
        "externalParameters":{{}},"resolvedDependencies":[]}}}}}}"#
    );
    assert_eq!(
        evaluate(doc.as_bytes(), &policy()),
        Err(ProvenanceError::UnknownField {
            object: "buildDefinition"
        })
    );
    // resolvedDependency entries are ResourceDescriptors: the enforced
    // fields are uri/name/digest; descriptor extras are open-by-spec
    // and must parse (bounded by the document budget), not be refused
    // like closed scopes.
    let with_extras = provenance_json(
        BUILDER,
        subject_digest,
        &format!(
            r#"{{"uri":"pkg:acme/toolchain","downloadLocation":"https://acme.example/toolchain","mediaType":"application/octet-stream","annotations":{{"arch":"amd64"}},"digest":{{"sha256":"{}"}}}}"#,
            material_digest_hex()
        ),
    );
    let record = evaluate(&with_extras, &policy()).expect("descriptor extras are open-by-spec");
    assert_eq!(record.matched_materials(), ["pkg:acme/toolchain"]);
    // Duplicate keys refuse (the shared parser class).
    let duplicated = String::from_utf8(provenance_json(
        BUILDER,
        subject_digest,
        &dependency("pkg:acme/toolchain", &material_digest_hex()),
    ))
    .unwrap()
    .replace("\"predicateType\":\"https://slsa.dev/provenance/v1\"", "\"predicateType\":\"https://slsa.dev/provenance/v1\",\"predicateType\":\"https://slsa.dev/provenance/v1\"");
    assert_eq!(
        evaluate(duplicated.as_bytes(), &policy()),
        Err(ProvenanceError::DuplicateKey)
    );
    // Material shape refusals on the policy side.
    assert!(Material::new("", Digest::parse(ARTIFACT).expect("d")).is_err());
}

#[test]
fn oversized_provenance_refuses() {
    let filler = "k".repeat(65 * 1024);
    let document = format!(
        r#"{{"_type":"https://in-toto.io/Statement/v1","smuggled_filler":"{filler}",
        "subject":[{{"digest":{{"sha256":"{}"}}}}],"predicateType":"https://slsa.dev/provenance/v1",
        "predicate":{{}}}}"#,
        ARTIFACT.trim_start_matches("sha256:")
    );
    assert_eq!(
        evaluate(document.as_bytes(), &policy()),
        Err(ProvenanceError::TooLarge { limit: 64 * 1024 })
    );
}
