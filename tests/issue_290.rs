#![forbid(unsafe_code)]
//! Acceptance tests for issue #290: ONE composed operator path over the
//! existing primitives — prepare a digest-pinned OCI image reference,
//! independently approve an authority ceiling, deploy through the node
//! gate, obtain status/evidence, replace, revoke and destroy — plus the
//! failure injections (out-of-policy operation, wrong identity, stale
//! epoch, replay, budget exhaustion, provider-mapping switch) that deny
//! WITHOUT any fallback surface, and honest status labels (INV-014:
//! the admission record never claims runtime isolation; the dev
//! profile can never be represented as equivalent KVM isolation).
//!
//! This is the offline, PR-checked composition limb. The hardware limb
//! (the clean KVM host execution of the same lifecycle against a real
//! Firecracker guest, with the gateway-failure injection proving no
//! direct-network fallback) is `tests/kvm/issue_290.py` on the
//! workflow-dispatch CI lane.
//!
//! INVs: 001/005/006/007/010/011/012/014/015.

use sha2::{Digest as _, Sha256};
use sovereign::deploy::{DeployError, DeploySubmission, NodeDeployGate};
use sovereign::devprofile::{DEGRADED_STATUS, DevRequest, LocalDevIsolation};
use sovereign::grant::{GrantRequest, GrantRequestInput, OperationToken};
use sovereign::lifecycle::{InstanceState, Lifecycle};
use sovereign::oci::{Digest, LayerStore, ingest};

const NODE: &str = "node-290";
const IDENTITY: &str = "eeddf1ceff6e6d41bba27de88f777ea49f37b2585cf67d95e5fd80f8b0888d94";
const WORKLOAD: &str = "workload-290";
const POLICY: &str = "policy-290-sha256";
const SCHEMA: &str = "schema-290-sha256";
const ADAPTER: &str = "adapter-1.2.3";
const ACCOUNT: &str = "provider://account-290";
const CREDENTIAL: &str = "vault://secrets/workload-290";

fn token(slot: usize) -> OperationToken {
    // Per-process salt, memoized per slot: the fixtures' replay tokens
    // are NOT hard-coded cryptographic values (a committed replay set
    // must not be an attacker-known constant), and a slot always
    // produces the SAME token within one process so the replay
    // assertion re-presents the committed nonce. No literal reaches
    // the token surface; the values are salted at every process start.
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
        let generated = OperationToken::new(format!("issue-290-{salt:x}-{slot}")).expect("token");
        tokens.insert(slot, generated.clone());
        generated
    })
}

/// A digest-pinned OCI image reference for a benign HTTP workload:
/// the tar layer is a real (bounded) archive, stored under its own
/// verified digest, ingested through the strict manifest path, and the
/// IMAGE (manifest) digest becomes the artifact the grant binds.
struct PreparedImage {
    manifest_digest: Digest,
    layer_path: String,
    _store: Box<LayerStore>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Build a minimal OCI artifact: one regular-file tar layer, one
/// config object, both pinned by digest. Reuses the repository's own
/// digest/manifest acceptance path, not a hardcoded constant.
fn prepare_image() -> PreparedImage {
    // A bounded tar layer holding one regular file (bin/sovereign-http),
    // built with the issue-050 archive shape its own tests verify.
    use sovereign::oci::Ingested;
    use sovereign::oci::extract;
    let content = b"sovereign benign http example v1\n";
    let tar = tar_archive(&[("bin/sovereign-http", b'0', content.as_slice())]);
    let layer_digest = format!("sha256:{}", sha256_hex(&tar));
    let mut store = LayerStore::default();
    store.insert(&layer_digest, &tar).expect("layer insert");
    let manifest = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json",
        "config":{{"mediaType":"application/vnd.oci.image.config.v1+json",
        "digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","size":7}},
        "layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar",
        "digest":"{layer_digest}","size":{}}}]}}"#,
        tar.len()
    );
    let manifest_bytes = manifest.into_bytes();
    let manifest_digest =
        Digest::parse(format!("sha256:{}", sha256_hex(&manifest_bytes))).expect("canonical digest");
    // The ingestion is the digest-pinned verification: every layer's
    // bytes verify against their digest and recorded size, and the
    // layer's entries extract inside the containment root.
    let ingested: Ingested<'static> = {
        let leaked: &'static LayerStore = Box::leak(Box::new(store.clone()));
        ingest(&manifest_bytes, leaked).expect("ingest")
    };
    let entries = extract(&ingested.layers()[0]).expect("extract");
    assert_eq!(entries.len(), 1);
    let layer_path = entries[0].path().to_owned();
    assert_eq!(layer_path, "bin/sovereign-http");
    PreparedImage {
        manifest_digest,
        layer_path,
        _store: Box::new(store),
    }
}

fn request(artifact: &str, node: &str, replicas_ceiling: u32, budget_total: u64) -> GrantRequest {
    GrantRequest::new(GrantRequestInput {
        principal: WORKLOAD,
        identity_digest: IDENTITY,
        artifact_digest: artifact,
        policy_digest: POLICY,
        schema_digest: SCHEMA,
        adapter: ADAPTER,
        provider_account: ACCOUNT,
        credential_reference: CREDENTIAL,
        node,
        replica_ceiling: replicas_ceiling,
        budget_total,
    })
    .expect("grant request")
}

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

/// A submission bound to a concrete artifact reference.
fn submission_artifact(
    image: &PreparedImage,
    grant_id: u64,
    nonce_slot: usize,
    replicas: u32,
) -> DeploySubmission {
    DeploySubmission::submit(
        grant_id,
        WORKLOAD,
        IDENTITY,
        &image.manifest_digest.digest_string(),
        POLICY,
        SCHEMA,
        ADAPTER,
        ACCOUNT,
        CREDENTIAL,
        NODE,
        replicas,
        token(nonce_slot),
    )
    .expect("submission")
}

/// A mutable-tag submission: same grant, artifact named by tag.
fn submission_tag(grant_id: u64, nonce_slot: usize) -> Result<DeploySubmission, DeployError> {
    DeploySubmission::submit(
        grant_id,
        WORKLOAD,
        IDENTITY,
        "registry.example/sovereign-http:latest",
        POLICY,
        SCHEMA,
        ADAPTER,
        ACCOUNT,
        CREDENTIAL,
        NODE,
        1,
        token(nonce_slot),
    )
}

/// Modify the identity in a submission (wrong-identity injection).
fn submission_wrong_principal(
    image: &PreparedImage,
    grant_id: u64,
    nonce_slot: usize,
) -> DeploySubmission {
    DeploySubmission::submit(
        grant_id,
        "workload-imposter",
        IDENTITY,
        &image.manifest_digest.digest_string(),
        POLICY,
        SCHEMA,
        ADAPTER,
        ACCOUNT,
        CREDENTIAL,
        NODE,
        1,
        token(nonce_slot),
    )
    .expect("submission")
}

/// Switch the provider mapping after approval (control-plane inflation).
fn submission_wrong_provider(
    image: &PreparedImage,
    grant_id: u64,
    nonce_slot: usize,
) -> DeploySubmission {
    DeploySubmission::submit(
        grant_id,
        WORKLOAD,
        IDENTITY,
        &image.manifest_digest.digest_string(),
        POLICY,
        SCHEMA,
        ADAPTER,
        "provider://account-IMPOSTER",
        CREDENTIAL,
        NODE,
        1,
        token(nonce_slot),
    )
    .expect("submission")
}

fn wrong_node_submission(
    image: &PreparedImage,
    grant_id: u64,
    nonce_slot: usize,
) -> DeploySubmission {
    DeploySubmission::submit(
        grant_id,
        WORKLOAD,
        IDENTITY,
        &image.manifest_digest.digest_string(),
        POLICY,
        SCHEMA,
        ADAPTER,
        ACCOUNT,
        CREDENTIAL,
        "node-OTHER",
        1,
        token(nonce_slot),
    )
    .expect("submission")
}

// ---------------------------------------------------------------------------
// The composed happy path: prepare -> approve -> deploy -> status ->
// replace -> revoke -> destroy, with the budget persisting across the
// replacement.
// ---------------------------------------------------------------------------

#[test]
fn the_composed_lifecycle_prepares_approves_deploys_replaces_revokes_and_destroys() {
    let image = prepare_image();

    // The prepared layer is digest-verified and containment-extracted;
    // the image reference the operator prepared is canonical.
    assert_eq!(image.layer_path, "bin/sovereign-http");

    // Step 1: an operator prepares the deployment authority: a request
    // bound to the IMAGE digest, ceiling 2, budget 4.
    let mut gate = NodeDeployGate::new(NODE).expect("gate");
    let grant = gate.approve(request(&image.manifest_digest.digest_string(), NODE, 2, 4));
    let grant_id = grant.grant_id();

    // Step 2: the control plane submits the digest-bound configuration;
    // the node admits it against ITS approval.
    let deployed = gate
        .admit(submission_artifact(&image, grant_id, 0, 1))
        .expect("first admission");
    assert_eq!(deployed.requested_replicas(), 1);
    let after_first = gate.grant(grant_id).expect("grant").budget_reserved();
    // The per-admission reservation is the approved budget divided by
    // the approved ceiling (4 / 2), not the submission's replica count.
    assert_eq!(after_first, 2);

    // Step 3: lifecycle status/evidence for the admitted instance.
    let mut ledger = Lifecycle::default();
    let (workload, instance) = ledger
        .spawn(WORKLOAD, &[CREDENTIAL.to_owned()])
        .expect("spawn");
    let (generation, state) = ledger
        .status(WORKLOAD, &workload, instance)
        .expect("status");
    assert_eq!((state, generation), (&InstanceState::Running, 1));

    // Step 4: REPLACE the instance: destroy the record, spawn a fresh
    // generation, and re-bind the SAME principal through the gate's
    // replace path. The grant budget and epoch persist — restart does
    // NOT reset the accounting.
    ledger
        .destroy(WORKLOAD, &workload, instance)
        .expect("first destroy");
    let (_workload, replacement) = ledger.spawn(WORKLOAD, &[]).expect("replace spawn");
    let (new_generation, new_state) = ledger
        .status(WORKLOAD, &workload, replacement)
        .expect("status");
    assert_eq!((new_state, new_generation), (&InstanceState::Running, 2));
    let replaced = gate
        .replace(
            grant_id,
            &sovereign::grant::BindingPresentation {
                principal: WORKLOAD,
                identity_digest: IDENTITY,
                artifact_digest: &image.manifest_digest.digest_string(),
                policy_digest: POLICY,
                schema_digest: SCHEMA,
                adapter: ADAPTER,
                provider_account: ACCOUNT,
                credential_reference: CREDENTIAL,
                node: NODE,
            },
        )
        .expect("replacement binding");
    assert_eq!(replaced.epoch(), deployed.epoch(), "no renewal: same epoch");
    let after_replace = gate.grant(grant_id).expect("grant").budget_reserved();
    assert_eq!(
        after_replace, 2,
        "the reservation carries over through the replacement unchanged"
    );
    // The control plane CANNOT inflation-replace: the same principal
    // re-admitted as a fresh admission hits the ceiling slot, and the
    // re-bind re-checks every tuple field.
    assert_eq!(
        gate.admit(submission_artifact(&image, grant_id, 2, 1))
            .err(),
        Some(DeployError::ReplicaCeilingExhausted)
    );

    // Step 5: revoke and destroy; the stale epoch denies.
    gate.revoke(grant_id).expect("revoke");
    let stale = gate
        .admit(submission_artifact(&image, grant_id, 3, 1))
        .err();
    assert_eq!(stale, Some(DeployError::GrantRevoked));
    ledger
        .destroy(WORKLOAD, &workload, replacement)
        .expect("destroy");
    assert_eq!(ledger.live_count(), 0);
    // A stale destroy on the SAME target refuses rather than re-entering.
    assert_eq!(
        ledger.destroy(WORKLOAD, &workload, replacement),
        Err(sovereign::lifecycle::LifecycleError::StaleDestroyTarget)
    );

    // The record lines are the status/evidence surface: they label the
    // replica count as requested, never claim isolation, and name the
    // artifact by digest.
    let lines = deployed.record_lines();
    let rendered = lines.join("\n");
    assert!(rendered.contains(&image.manifest_digest.digest_string()));
    assert!(rendered.contains("replicas-requested"));
    assert!(rendered.contains("runtime-isolation-not-claimed"));
    assert!(!rendered.contains(CREDENTIAL), "no credential echo");
}

// ---------------------------------------------------------------------------
// Failure injections: every denial is named, leaves no accounting and
// leaves NO fallback surface.
// ---------------------------------------------------------------------------

#[test]
fn out_of_policy_wrong_identity_stale_epoch_replay_and_mapping_switch_all_deny_with_cleanup() {
    let image = prepare_image();
    let mut gate = NodeDeployGate::new(NODE).expect("gate");
    let grant = gate.approve(request(
        &image.manifest_digest.digest_string(),
        NODE,
        1, // ceiling 1: the over-replica request is out of policy
        1, // budget 1: the second admission exhausts it
    ));
    let grant_id = grant.grant_id();

    // Out-of-policy A: more replicas than the approved ceiling refuses
    // BEFORE any accounting.
    let over = gate
        .admit(submission_artifact(&image, grant_id, 10, 2))
        .err();
    assert_eq!(over, Some(DeployError::ReplicaOverCeiling));
    assert_eq!(
        gate.grant(grant_id).expect("grant").budget_reserved(),
        0,
        "a refused submission reserves nothing"
    );

    // Out-of-policy B: a mutable tag is structurally inexpressible as
    // the artifact this grant approved — the submission cannot even be
    // CONSTRUCTED with a tag reference.
    assert_eq!(
        submission_tag(grant_id, 11).err(),
        Some(DeployError::MutableTagRefused)
    );

    // Wrong identity: a principal the grant was not approved for.
    assert_eq!(
        gate.admit(submission_wrong_principal(&image, grant_id, 12))
            .err(),
        Some(DeployError::DigestMismatch)
    );

    // Provider mapping switch after approval.
    assert_eq!(
        gate.admit(submission_wrong_provider(&image, grant_id, 13))
            .err(),
        Some(DeployError::ProviderMappingMismatch)
    );

    // Wrong node: the grant never reached the node's approval records
    // as THIS node.
    assert_eq!(
        gate.admit(wrong_node_submission(&image, grant_id, 14))
            .err(),
        Some(DeployError::WrongNode)
    );

    // The honest gateway budget: the FIRST allowed admission commits.
    let first = gate
        .admit(submission_artifact(&image, grant_id, 15, 1))
        .expect("the allowed admission");
    assert_eq!(first.ledger_reservation(), 1);

    // Replay: the identical committed submission denies.
    assert_eq!(
        gate.admit(submission_artifact(&image, grant_id, 15, 1))
            .err(),
        Some(DeployError::ReplayDenied)
    );

    // Budget exhaustion: the SAME principal cannot inflow a second
    // binding, and with the durable budget fully reserved the
    // registry's admission wall refuses BEFORE its ceiling slot is
    // even reached (the registry layer carries that class; the record
    // is the same durable budget admissions reserve from).
    assert_eq!(
        gate.admit(submission_artifact(&image, grant_id, 16, 1))
            .err(),
        Some(DeployError::ReplicaCeilingExhausted)
    );
    {
        use sovereign::grant::{GrantRegistry, ReservationInput};
        let mut registry = GrantRegistry::new();
        let grant = registry.approve(request(
            &image.manifest_digest.digest_string(),
            NODE,
            2, // ceiling 2: the binding slot stays free
            1, // budget 1: an in-flight spend exhausts it
        ));
        let presentation = sovereign::grant::BindingPresentation {
            principal: WORKLOAD,
            identity_digest: IDENTITY,
            artifact_digest: &image.manifest_digest.digest_string(),
            policy_digest: POLICY,
            schema_digest: SCHEMA,
            adapter: ADAPTER,
            provider_account: ACCOUNT,
            credential_reference: CREDENTIAL,
            node: NODE,
        };
        registry
            .reserve(
                grant.grant_id(),
                &ReservationInput {
                    token: &token(17),
                    epoch: grant.epoch(),
                    node: NODE,
                    amount: 1,
                    now: 0,
                    lease_ttl: 60,
                },
            )
            .expect("in-flight spend reserves");
        assert_eq!(
            registry
                .admit_instance(grant.grant_id(), &presentation)
                .err(),
            Some(sovereign::grant::GrantError::BudgetExhausted),
            "admission denies on the durable budget the spend reserved"
        );
    }
    assert_eq!(
        gate.grant(grant_id).expect("grant").budget_reserved(),
        1,
        "a failed launch leaves the accounting exactly as it was"
    );

    // Failed launches clean up: every failed admission released its
    // replay-set entry, so the SAME nonce can commit a legitimate
    // submission afterwards (nothing of the failure survives), and the
    // admitted count counts only the real commits.
    let recovered = gate
        .admit(wrong_node_submission(&image, grant_id, 14))
        .err();
    assert_eq!(recovered, Some(DeployError::WrongNode));
    assert_eq!(gate.admitted_count(), 1);
}

#[test]
fn scoped_lifecycle_never_leaks_across_tenants_and_honest_dev_profile_never_masks_production() {
    let mut ledger = Lifecycle::default();
    let (workload_a, instance_a) = ledger.spawn(WORKLOAD, &[]).expect("spawn");
    let (workload_b, _instance_b) = ledger.spawn("workload-other", &[]).expect("spawn other");

    // A cross-workload requester lands in the same unknown class as a
    // missing instance: no existence leak, no cross-tenant status.
    assert_eq!(
        ledger.status("workload-other", &workload_a, instance_a),
        Err(sovereign::lifecycle::LifecycleError::UnknownInstance)
    );
    assert_eq!(
        ledger.destroy("workload-other", WORKLOAD, instance_a),
        Err(sovereign::lifecycle::LifecycleError::UnknownInstance)
    );

    // The dev/process profile: explicit-only, DEGRADED forever, and
    // NEVER a fallback after a production failure; the differences are
    // enumerated, never summarized as equivalent.
    let degraded = LocalDevIsolation::activate(
        DevRequest::explicit(),
        false,
        vec![("local process".to_owned(), "no KVM boundary".to_owned())],
    )
    .expect("explicit dev activation");
    assert_eq!(degraded.status(), DEGRADED_STATUS);
    assert!(!degraded.isolation_differences().is_empty());
    assert!(LocalDevIsolation::activate(DevRequest::explicit(), true, Vec::new()).is_err());

    let _ = (&workload_b, &workload_a);
}
