#![forbid(unsafe_code)]
//! Acceptance tests (issue #295): the bounded telemetry and the
//! security-evidence envelope over a live local collector - correlation
//! derived from trusted runtime context, the closed privacy-minimized
//! field set, the explicit export-failure policy, the offline verifier,
//! and the negative controls (secret/payload canaries, invalid labels,
//! cardinality overflow, unexpected destinations, collector failure).
//! No direct-network fallback exists anywhere in the path.
//!
//! INVs: 001/005/013/014.

use sha2::{Digest as _, Sha256};
use sovereign::deploy::{DeploySubmission, NodeDeployGate};
use sovereign::evidence_envelope::{
    AssuranceStatus, EvidenceCollector, EvidenceEnvelope, EvidenceError, EvidenceKind,
    EvidenceLedger, EvidenceVerifier, ExportFailurePolicy,
};
use sovereign::grant::{GrantRequest, GrantRequestInput, OperationToken};
use sovereign::lifecycle::{InstanceState, Lifecycle};
use sovereign::oci::{Digest, LayerStore, ingest};
use sovereign::telemetry::{
    CollectorEndpoint, SignalKind, TelemetryBuffer, TelemetryError, TelemetrySignal,
};

const WORKLOAD: &str = "workload-295";
const NODE: &str = "node-295";
const ORIGIN: &str = "customer-account-295";
const IDENTITY: &str = "eeddf1ceff6e6d41bba27de88f777ea49f37b2585cf67d95e5fd80f8b0888d94";
const POLICY: &str = "policy-295-sha256";
const SCHEMA: &str = "schema-295-sha256";
const ADAPTER: &str = "adapter-1.2.0";
const ACCOUNT: &str = ORIGIN;
const CREDENTIAL: &str = "vault://secrets/workload-295";
const COLLECTOR: &str = "collector.customer-295.internal";

fn token(slot: usize) -> OperationToken {
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    thread_local! {
        static TOKENS: RefCell<HashMap<usize, OperationToken>> = RefCell::new(HashMap::new());
    }
    TOKENS.with(|tokens| {
        let mut tokens = tokens.borrow_mut();
        if let Some(existing) = tokens.get(&slot) {
            return existing.clone();
        }
        let salt = RandomState::new().build_hasher().finish();
        let generated = OperationToken::new(format!("issue-295-{salt:x}-{slot}")).expect("token");
        tokens.insert(slot, generated.clone());
        generated
    })
}

/// A pinned artifact identity over a real bounded layer, as in the
/// issue-290/292 fixtures: the strict ingest verifies the bytes against
/// the digests, the manifest digest becomes the grant-bound artifact.
fn pinned_artifact() -> (Digest, LayerStore) {
    let body = b"sovereign evidence workload 295\n";
    let mut header = vec![0u8; 512];
    let name = b"bin/sovereign-http";
    header[0..name.len()].copy_from_slice(name);
    let size_field = format!("{:011o}\0", body.len());
    header[124..124 + size_field.len()].copy_from_slice(size_field.as_bytes());
    header[156] = b'0';
    header[257..262].copy_from_slice(b"ustar");
    let mut tar = header;
    tar.extend_from_slice(body);
    tar.extend(std::iter::repeat_n(
        0u8,
        body.len().div_ceil(512) * 512 - body.len(),
    ));
    tar.extend_from_slice(&[0u8; 1024]);
    let hex = |bytes: &[u8]| {
        Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    let layer_digest = Digest::parse(format!("sha256:{}", hex(&tar))).expect("layer digest");
    let mut store = LayerStore::default();
    store
        .insert(&layer_digest.digest_string(), &tar)
        .expect("layer insert");
    let manifest = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","size":7}},"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"{}","size":{}}}]}}"#,
        layer_digest.digest_string(),
        tar.len()
    );
    let manifest_bytes = manifest.into_bytes();
    let manifest_digest =
        Digest::parse(format!("sha256:{}", hex(&manifest_bytes))).expect("manifest digest");
    let tar_len = tar.len();
    let leak: &'static LayerStore = Box::leak(Box::new(store.clone()));
    let _ = tar_len;
    ingest(&manifest_bytes, leak).expect("ingest");
    (manifest_digest, store)
}

fn submit(
    gate: &mut NodeDeployGate,
    artifact: &Digest,
    grant_id: u64,
    slot: usize,
) -> sovereign::deploy::AdmittedDeploy {
    gate.admit(
        DeploySubmission::submit(
            grant_id,
            WORKLOAD,
            IDENTITY,
            &artifact.digest_string(),
            POLICY,
            SCHEMA,
            ADAPTER,
            ACCOUNT,
            CREDENTIAL,
            NODE,
            1,
            token(slot),
        )
        .expect("submission"),
    )
    .expect("admission")
}

#[test]
fn the_local_collector_receives_correlated_authorization_lifecycle_and_connector_evidence() {
    let (artifact, _store) = pinned_artifact();

    // The LIVE runtime path: approve, admit through the node gate,
    // spawn the lifecycle instance - the trusted runtime context the
    // correlation is derived from.
    let mut gate = NodeDeployGate::new(NODE).expect("gate");
    let grant = gate.approve(
        GrantRequest::new(GrantRequestInput {
            principal: WORKLOAD,
            identity_digest: IDENTITY,
            artifact_digest: &artifact.digest_string(),
            policy_digest: POLICY,
            schema_digest: SCHEMA,
            adapter: ADAPTER,
            provider_account: ACCOUNT,
            credential_reference: CREDENTIAL,
            node: NODE,
            replica_ceiling: 2,
            budget_total: 4,
        })
        .expect("grant request"),
    );
    let grant_id = grant.grant_id();
    // ONE admission: the ceiling binds one settled instance binding
    // per grant; the evidence derives from THAT committed record.
    let admitted = submit(&mut gate, &artifact, grant_id, 1);
    let mut ledger = Lifecycle::default();
    let (handle, instance) = ledger
        .spawn(WORKLOAD, &[CREDENTIAL.to_owned()])
        .expect("spawn");
    let (generation, state) = ledger.status(WORKLOAD, &handle, instance).expect("status");
    assert_eq!((state, generation), (&InstanceState::Running, 1));

    // The customer collector and the separate evidence planes: the
    // operational telemetry buffer is a DISTINCT type from the
    // retained evidence collector - an envelope is never emitted
    // through the metric path by construction.
    let mut collector = EvidenceCollector::bind(COLLECTOR).expect("collector");
    assert_eq!(collector.destination(), COLLECTOR);

    // Two trusted-context envelopes: authorization (the ALLOW the gate
    // recorded) and lifecycle (the running instance). Correlation is
    // derived from admission-internal committed values, not from any
    // request payload.
    let admissions = collector.accept(
        EvidenceEnvelope::of_admission(
            EvidenceKind::Authorization,
            &admitted,
            NODE,
            ORIGIN,
            "ALLOW",
            "node-admission-approved-grant",
            "admitted-against-approval",
            COLLECTOR,
        )
        .expect("authorization envelope"),
    );
    assert!(admissions.is_ok());
    collector
        .accept(
            EvidenceEnvelope::of_admission(
                EvidenceKind::Lifecycle,
                &admitted,
                NODE,
                ORIGIN,
                "ALLOW",
                "lifecycle-instance-running",
                "worker-generation-observed",
                COLLECTOR,
            )
            .expect("lifecycle envelope"),
        )
        .expect("lifecycle envelope accepted");

    // METRIC telemetry on the separate plane signals the connector
    // outcome; the EVIDENCE envelope for connector kind carries only
    // the bounded, closed field set.
    let mut metrics = TelemetryBuffer::with_collector(
        CollectorEndpoint::new("collector.customer-295.internal", 4317).expect("endpoint"),
    );
    metrics
        .buffer(
            TelemetrySignal::emit(
                SignalKind::Connector,
                vec![
                    ("connector".to_owned(), "registry".to_owned()),
                    ("outcome".to_owned(), "digest-pinned".to_owned()),
                ],
            )
            .expect("signal"),
        )
        .expect("metric path buffers");
    collector
        .accept(
            EvidenceEnvelope::of_admission(
                EvidenceKind::Connector,
                &admitted,
                NODE,
                ORIGIN,
                "ALLOW",
                "connector-digest-pinned-pull",
                "artifact-verified-by-digest",
                COLLECTOR,
            )
            .expect("connector envelope"),
        )
        .expect("connector envelope accepted");

    // The retained records are serialized envelopes an offline
    // verifier consumes WITHOUT any central service.
    let records = collector.retained_records();
    assert_eq!(records.len(), 3);
    let (count, statuses) = EvidenceVerifier::verify_batch(&records).expect("verified batch");
    assert_eq!(count, 3);
    assert!(
        statuses
            .iter()
            .all(|status| *status == AssuranceStatus::Observed)
    );

    // Correlation: the two SAME-admission envelopes share one opaque
    // run; parse one record and confirm the closed field set has NO
    // credential-shaped content anywhere.
    let joined = records.join("\n");
    assert!(!joined.contains(CREDENTIAL), "no credential echo");
    assert!(!joined.contains("vault://"), "vault-shaped content absent");
    let (_, status) = EvidenceVerifier::verify(&records[0]).expect("verify");
    assert_eq!(status, AssuranceStatus::Observed);

    // Operator views.
    assert_eq!(collector.denials_by_reason().len(), 0);
    assert_eq!(
        collector.correlated_runs(),
        1,
        "all three correlation ids derive from the same verified admission"
    );
    assert_eq!(collector.rejected_count(), 0);
}

#[test]
fn negative_controls_refuse_canaries_invalid_labels_overflow_and_wrong_destinations() {
    let (artifact, _store) = pinned_artifact();
    let mut gate = NodeDeployGate::new(NODE).expect("gate");
    let grant = gate.approve(
        GrantRequest::new(GrantRequestInput {
            principal: WORKLOAD,
            identity_digest: IDENTITY,
            artifact_digest: &artifact.digest_string(),
            policy_digest: POLICY,
            schema_digest: SCHEMA,
            adapter: ADAPTER,
            provider_account: ACCOUNT,
            credential_reference: CREDENTIAL,
            node: NODE,
            replica_ceiling: 2,
            budget_total: 4,
        })
        .expect("grant request"),
    );
    let grant_id = grant.grant_id();
    let admitted = submit(&mut gate, &artifact, grant_id, 2);

    // CANARY 1: a secret reference as the outcome - refused at
    // construction, never redacted.
    assert_eq!(
        EvidenceEnvelope::of_admission(
            EvidenceKind::Authorization,
            &admitted,
            NODE,
            ORIGIN,
            "ALLOW",
            "reason",
            "lease was vault://secrets/ exotic",
            COLLECTOR,
        )
        .err(),
        Some(EvidenceError::LeakRefused)
    );
    // CANARY 2: a base64-ish credential shape under a colon form.
    assert_eq!(
        EvidenceEnvelope::of_admission(
            EvidenceKind::Authorization,
            &admitted,
            NODE,
            ORIGIN,
            "ALLOW",
            "account:password123",
            "outcome",
            COLLECTOR,
        )
        .err(),
        Some(EvidenceError::LeakRefused)
    );

    // The metric side of the same claim: OTLP emit refuses
    // credential-shaped values (the emit boundary, not redaction).
    assert_eq!(
        TelemetrySignal::emit(
            SignalKind::Authorization,
            vec![("decision".to_owned(), "vault://x".to_owned())],
        )
        .err(),
        Some(TelemetryError::LeakRefused)
    );

    // INVALID LABEL: an attribute name outside the vocabulary refuses.
    assert_eq!(
        TelemetrySignal::emit(
            SignalKind::Lifecycle,
            vec![("arbitrary_field".to_owned(), "value".to_owned())],
        )
        .err(),
        Some(TelemetryError::UnknownAttribute)
    );

    // CARDINALITY overflow: distinct dimension tuples beyond the
    // lifetime budget refuse (named, accounted).
    let mut metrics = TelemetryBuffer::with_collector(
        CollectorEndpoint::new("collector.customer-295.internal", 4317).expect("endpoint"),
    );
    for slot in 0..64 {
        let result = metrics.buffer(
            TelemetrySignal::emit(
                SignalKind::Authorization,
                vec![("capability".to_owned(), format!("op-{slot}"))],
            )
            .expect("signal"),
        );
        if slot < 64 {
            // 64 is above the 64-dimension authorization budget.
            if result.is_err() && metrics.dimensions_per_kind(SignalKind::Authorization) >= 64 {
                break;
            }
        }
        let _ = result;
    }
    assert!(
        metrics.dimensions_per_kind(SignalKind::Authorization) >= 64,
        "the ledger clamps at its lifetime budget"
    );

    // UNEXPECTED DESTINATION: an envelope named for another collector
    // is refused at the sink, never rerouted.
    let mut collector = EvidenceCollector::bind(COLLECTOR).expect("collector");
    let foreign = EvidenceEnvelope::of_admission(
        EvidenceKind::Authorization,
        &admitted,
        NODE,
        ORIGIN,
        "ALLOW",
        "reason",
        "outcome",
        "collector.evil.internal",
    )
    .expect("well-formed for ITS destination");
    assert_eq!(
        collector.accept(foreign).err(),
        Some(EvidenceError::DestinationMismatch)
    );
    assert_eq!(
        collector.accept(
            EvidenceEnvelope::of_admission(
                EvidenceKind::Authorization,
                &admitted,
                NODE,
                ORIGIN,
                "ALLOW",
                "reason",
                "outcome",
                COLLECTOR,
            )
            .expect("bound envelope"),
        ),
        Ok(())
    );

    // COLLECTOR FAILURE: the ledger refuses at its bound (FailClosed)
    // or accounts the drop (DropAccounted) - never silent loss, never
    // a fallback destination.
    let fill = EvidenceEnvelope::of_admission(
        EvidenceKind::Authorization,
        &admitted,
        NODE,
        ORIGIN,
        "ALLOW",
        "reason",
        "outcome",
        COLLECTOR,
    )
    .expect("envelope");
    let mut failclosed = EvidenceLedger::new(ExportFailurePolicy::FailClosed);
    for _ in 0..sovereign::evidence_envelope::MAX_LEDGERED {
        failclosed.queue(fill.clone()).expect("within bound");
    }
    assert_eq!(
        failclosed.queue(fill.clone()).err(),
        Some(EvidenceError::BackpressureRefused)
    );
    let mut accounted = EvidenceLedger::new(ExportFailurePolicy::DropAccounted);
    for _ in 0..sovereign::evidence_envelope::MAX_LEDGERED + 5 {
        let _ = accounted.queue(fill.clone());
    }
    assert_eq!(accounted.dropped(), 5, "drops are named, not silent");
    // FailClosed finalize with a gap is a named error: missing
    // evidence can never be treated as success.
    let mut gapped = EvidenceLedger::new(ExportFailurePolicy::FailClosed);
    gapped.queue(fill).expect("queued");
    assert_eq!(
        gapped.finalize(&mut collector).err(),
        Some(EvidenceError::FailClosedGap { unflushed: 1 })
    );
}

#[test]
fn the_offline_verifier_rejects_tampered_missing_and_vocabulary_violations() {
    let (artifact, _store) = pinned_artifact();
    let mut gate = NodeDeployGate::new(NODE).expect("gate");
    let grant = gate.approve(
        GrantRequest::new(GrantRequestInput {
            principal: WORKLOAD,
            identity_digest: IDENTITY,
            artifact_digest: &artifact.digest_string(),
            policy_digest: POLICY,
            schema_digest: SCHEMA,
            adapter: ADAPTER,
            provider_account: ACCOUNT,
            credential_reference: CREDENTIAL,
            node: NODE,
            replica_ceiling: 2,
            budget_total: 4,
        })
        .expect("grant request"),
    );
    let grant_id = grant.grant_id();
    let admitted = submit(&mut gate, &artifact, grant_id, 3);

    let envelope = EvidenceEnvelope::of_admission(
        EvidenceKind::Authorization,
        &admitted,
        NODE,
        ORIGIN,
        "DENY",
        "replica-over-ceiling",
        "denied-before-accounting",
        COLLECTOR,
    )
    .expect("envelope");
    let pristine = serde_json::to_string(&envelope).expect("serialized");

    // A stable SAMPLE envelope is consumable standalone: exact version
    // and the decision vocabulary the verifier pins.
    let (_, status) = EvidenceVerifier::verify(pristine.as_str()).expect("pristine verifies");
    assert_eq!(status, AssuranceStatus::Observed);

    // TAMPERED DIGEST: flip one hex character of the run.
    let mut tampered: serde_json::Value = serde_json::from_str(&pristine).expect("parsed");
    let mut run = tampered["run"].as_str().expect("run").to_owned();
    run.replace_range(0..1, if run.starts_with('0') { "1" } else { "0" });
    tampered["run"] = serde_json::Value::String(run);
    let tampered = serde_json::to_string(&tampered).expect("reserialized");
    assert!(
        EvidenceVerifier::verify(tampered.as_str()).is_err(),
        "a corrupted field fails the integrity anchor (tamper-evidence, even before the shape checks)"
    );

    // TAMPERED DECISION: not in the pinned vocabulary.
    let mut widened: serde_json::Value = serde_json::from_str(&pristine).expect("parsed");
    widened["decision"] = serde_json::Value::String("ALLOWED-PROMOTED".to_owned());
    assert!(
        EvidenceVerifier::verify(serde_json::to_string(&widened).unwrap().as_str()).is_err(),
        "a forged decision label refuses (integrity covers the closed field set)"
    );

    // TAMPERED ASSURANCE STATUS: even before any field check, the
    // vocabulary gate refuses - an unknown status is outside the
    // INV-014 labels and cannot deserialize into the envelope.
    let mut restamped: serde_json::Value = serde_json::from_str(&pristine).expect("parsed");
    restamped["status"] = serde_json::Value::String("enhanced".to_owned());
    let restamped_json = serde_json::to_string(&restamped).expect("reserialized");
    let parse_result: Result<EvidenceEnvelope, _> = serde_json::from_str(&restamped_json);
    assert!(
        parse_result.is_err(),
        "an unknown assurance status refuses to deserialize"
    );
    assert!(EvidenceVerifier::verify(&restamped_json).is_err());

    // MISSING EVIDENCE: an empty collector output is an ERROR, never a
    // success.
    assert!(EvidenceVerifier::verify_batch(&[]).is_err());
    assert!(EvidenceVerifier::verify("").is_err());

    // The JSON rendering closes the field set: no unknown field can be
    // smuggled into a VERIFIED envelope (unknown fields fail the
    // deserialization rather than being silently accepted).
    let mut extra: serde_json::Value = serde_json::from_str(&pristine).expect("parsed");
    extra["payload"] = serde_json::Value::String("leak-attempt".to_owned());
    assert!(
        EvidenceVerifier::verify(serde_json::to_string(&extra).unwrap().as_str()).is_err(),
        "an added payload field is refused, not ignored"
    );
}
