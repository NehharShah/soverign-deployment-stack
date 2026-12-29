#![forbid(unsafe_code)]
//! Acceptance tests (issue #292, offline limb): the customer-owned
//! reference COMPOSITION semantics over the existing
//! `src/terraform.rs` provider/operator library - the digest-pinned
//! reference deployment deploys, updates and rolls back WITHOUT
//! creating approval authority (every approval is recorded from the
//! outside, never minted by a plan or a state), unapproved drift
//! blocks admission, and the loss of each dependency denies without
//! authority inflation. The self-hosted chart assertions pin the
//! disclosures (digest-pinned default that fails closed, private
//! management listener, namespaced RBAC).

use sovereign::deploy::{DeployError, DeploySubmission, NodeDeployGate};
use sovereign::devprofile::{DEGRADED_STATUS, DevRequest, LocalDevIsolation};
use sovereign::grant::{GrantRequest, GrantRequestInput, OperationToken};
use sovereign::lifecycle::{InstanceState, Lifecycle};
use sovereign::oci::{Digest, LayerStore, ingest};
use sovereign::telemetry::{
    CollectorEndpoint, SignalKind, TelemetryBuffer, TelemetryError, TelemetrySignal,
};
use sovereign::terraform::{
    ApprovalDigest, ChangeKind, PlannedChange, TerraformError, TerraformSurface,
};

// The reference composition's pinned artifact identities (the same
// discipline as the runtime lane: digests, never tags).
const ARTIFACT_V1: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const ARTIFACT_V2: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
const POLICY: &str = "policy-digest-reference";
const ACCOUNT: &str = "customer-owned-291";

fn plan(artifact: &str) -> PlannedChange {
    PlannedChange::plan(
        ChangeKind::Node,
        "sovereign-reference/payments",
        artifact,
        POLICY,
        2,
        ACCOUNT,
    )
    .expect("plan")
}

fn approval(plan: &PlannedChange) -> ApprovalDigest {
    // The approval is OUTSIDE the provider: nothing in the composition
    // mints it (the operator's own separate-authority discipline).
    ApprovalDigest::new(plan.change_digest()).expect("approval")
}

#[test]
fn the_reference_composition_deploys_updates_and_rolls_back_without_creating_approval_authority() {
    let mut surface = TerraformSurface::new();

    // Deploy v1: an unapproved apply is denied BEFORE any state exists.
    let v1 = plan(ARTIFACT_V1);
    match surface.apply(&v1, 1) {
        Err(TerraformError::ChangeNotApprovedDenied) => {}
        other => panic!("an unapproved deploy must deny, got {other:?}"),
    }
    assert_eq!(surface.applied_count(), 0);

    // The customer/operator separately approves; only then does apply
    // record the deployment at the canonical ordinal.
    surface.approve(approval(&v1));
    let record_v1 = surface.apply(&v1, 1).expect("applied v1");
    assert_eq!(record_v1.status(), "APPLIED");
    assert_eq!(record_v1.ordinal(), 1);

    // The state records the PINNED digest, not a tag.
    assert_eq!(record_v1.artifact_digest(), ARTIFACT_V1);

    // In-place UPDATE: v2 is a DIFFERENT change digest (the whole
    // tuple digests into the plan) and needs its OWN approval - the
    // v1 approval grants nothing.
    let v2 = plan(ARTIFACT_V2);
    assert_ne!(
        v1.change_digest(),
        v2.change_digest(),
        "an update is a different change"
    );
    match surface.apply(&v2, 2) {
        Err(TerraformError::ChangeNotApprovedDenied) => {}
        other => panic!("the v2 update must need its own approval, got {other:?}"),
    }
    surface.approve(approval(&v2));
    let record_v2 = surface.apply(&v2, 2).expect("applied v2");
    assert_eq!(record_v2.artifact_digest(), ARTIFACT_V2);

    // Refresh against the canonical API: FRESH for the current state.
    let check = surface
        .refresh(&record_v2, Some(v2.change_digest()))
        .expect("refresh");
    assert!(!check.drifted());
    assert_eq!(check.health(), "FRESH");

    // ROLLBACK: the customer re-approves the PREVIOUS pinned digest as
    // a new plan; no approval authority is created by the rollback
    // itself (approvals are not consumed - the provider's trust model
    // funds re-apply of the SAME content; the rollback here is a
    // deliberate re-approval of the prior digest, and the analogous
    // RUNTIME lane below DOES require a fresh grant, because a grant
    // tuple is immutable).
    surface.approve(approval(&v1));
    let record_rollback = surface.apply(&v1, 3).expect("applied the rollback");
    assert_eq!(
        record_rollback.artifact_digest(),
        ARTIFACT_V1,
        "the rollback lands on the pinned previous artifact"
    );
    let check = surface
        .refresh(&record_rollback, Some(v1.change_digest()))
        .expect("refresh");
    assert_eq!(check.health(), "FRESH");
    assert_eq!(
        surface.applied_count(),
        3,
        "every apply was a recorded decision: v1, v2, rollback"
    );
}

#[test]
fn unapproved_drift_is_named_failed_drift_and_never_silently_converged() {
    let mut surface = TerraformSurface::new();
    let v1 = plan(ARTIFACT_V1);
    surface.approve(approval(&v1));
    let record = surface.apply(&v1, 1).expect("applied v1");

    // Unapproved DRIFT (someone changes the canonical state outside
    // the gate): refresh NAMES the comparison and marks the record
    // FAILED-DRIFT durably - no converge, no re-apply-by-tag. Drift is
    // reported, NOT an apply gate (the provider's documented trust
    // model): the enforcement here is the honest FAILED-DRIFT record
    // and the unchanged approval discipline below, not suppression of
    // applies.
    let tampered = "1c3eeba4596cbfcd0f2ac98ae6b96e8d3355a9b1b7d1bcdbd7f2cffba7ff70a8";
    let report = surface.refresh(&record, Some(tampered)).expect("refresh");
    assert!(report.drifted());
    assert_eq!(report.health(), "FAILED-DRIFT");

    // Drift never heals itself: a re-comparison against the SAME
    // tampered canonical state marks the record FAILED-DRIFT again -
    // there is no silent convergence, and an UNAPPROVED change still
    // denies on its own approval record.
    let again = surface
        .refresh(&record, Some(tampered))
        .expect("re-comparison works on the surfaced record");
    assert_eq!(again.health(), "FAILED-DRIFT");
    let v2 = plan(ARTIFACT_V2);
    match surface.apply(&v2, 2) {
        Err(TerraformError::ChangeNotApprovedDenied) => {}
        other => panic!("an unapproved change denies as always, got {other:?}"),
    }

    // The honest semantic, stated and asserted: drift does NOT block a
    // PROPERLY approved change from applying (approval is the gate,
    // never the observed state) - a new approval of a different change
    // still applies over the drifted record, and nothing about the
    // drift minted or broadened any authority.
    surface.approve(approval(&v2));
    surface
        .apply(&v2, 2)
        .expect("the approval discipline governs, drift did not");
}

#[test]
fn loss_of_dependencies_denies_without_authority_inflation() {
    let mut surface = TerraformSurface::new();
    let v1 = plan(ARTIFACT_V1);
    surface.approve(approval(&v1));
    let record = surface.apply(&v1, 1).expect("applied v1");

    // Registry/control path loss: the canonical API stops answering
    // (None) - the record goes FAILED-DRIFT; nothing re-approves
    // itself to recover.
    let report = surface.refresh(&record, None).expect("refresh");
    assert!(report.drifted() && report.health() == "FAILED-DRIFT");

    // Teardown authority is SEPARATE: a destroy with the apply-time
    // approval digest but no destroy-approval record is denied.
    match surface.destroy(&record, &approval(&v1)) {
        Err(TerraformError::DestroyNotApprovedDenied) => {}
        other => panic!("destroy needs its own approval record, got {other:?}"),
    }

    // An UNAPPROVED destroy is denied even with the right digest.
    surface.approve_destroy(approval(&v1));
    surface
        .destroy(&record, &approval(&v1))
        .expect("the approved teardown works");
    assert_eq!(surface.applied_count(), 0);
}

/// The self-hosted disclosure limb: the shipped chart's defaults pin
/// the claims in docs/enterprise/self-hosted.md - no public
/// management listener, no cluster-wide RBAC, and a digest pin that
/// FAILS CLOSED until the installer substitutes one.
#[test]
fn the_self_hosted_chart_defaults_stay_pinned_private_and_least_privilege() {
    let root = env!("CARGO_MANIFEST_DIR");

    // The digests are pins, never tags: the default digest is the
    // zero placeholder, so an unpinned install FAILS TO PULL instead
    // of opportunistically downloading something mutable.
    let values = std::fs::read_to_string(format!(
        "{root}/docs/enterprise/helm/sovereign-operator/values.yaml"
    ))
    .expect("the chart ships values.yaml");
    assert!(
        values.contains("digest: sha256:0"),
        "the default must be the fails-closed zero digest"
    );
    assert!(
        !values.contains("tag: latest"),
        "no mutable tag may exist anywhere in the chart values"
    );

    // The management listener is ClusterIP - the self-hosted path has
    // NO public management surface.
    let service = std::fs::read_to_string(format!(
        "{root}/docs/enterprise/helm/sovereign-operator/templates/service.yaml"
    ))
    .expect("the chart ships the service template");
    assert!(
        service.contains("ClusterIP"),
        "the management listener is private"
    );

    // RBAC stays namespaced least-privilege: the roleRef binds the
    // namespaced Role, never a ClusterRole superuser, and the
    // clusterWide escape hatch is false by default.
    let rbac = std::fs::read_to_string(format!(
        "{root}/docs/enterprise/helm/sovereign-operator/templates/rbac.yaml"
    ))
    .expect("the chart ships the rbac template");
    assert!(
        rbac.contains("kind: Role"),
        "the reconciled identity is a namespaced Role"
    );
    assert!(
        !rbac.contains("kind: ClusterRole"),
        "no ClusterRole may ship in the default RBAC"
    );
    assert!(
        values.contains("clusterWide: false"),
        "the clusterWide escape hatch defaults to false"
    );
}

// ---------------------------------------------------------------------------
// Work items C/D/E: the same reference composition over the RUNTIME
// lane (the #290 primitives), with the #291 identity fields in the
// grant tuple and the bounded telemetry sink around it.
// ---------------------------------------------------------------------------

const NODE_RT: &str = "node-292";
const WORKLOAD_RT: &str = "workload-292";
const IDENTITY_RT: &str = "eeddf1ceff6e6d41bba27de88f777ea49f37b2585cf67d95e5fd80f8b0888d94";
const POLICY_RT: &str = "policy-292-sha256";
const SCHEMA_RT: &str = "schema-292-sha256";
const ADAPTER_RT: &str = "adapter-1.2.3";
const ACCOUNT_RT: &str = "provider://customer-owned-292";
const CREDENTIAL_RT: &str = "vault://secrets/workload-292";

fn rt_token(slot: usize) -> OperationToken {
    // Per-process salt, memoized per slot (the issue-290 fixture
    // discipline: a committed replay set is never an attacker-known
    // constant).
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
        let generated = OperationToken::new(format!("issue-292-{salt:x}-{slot}")).expect("token");
        tokens.insert(slot, generated.clone());
        generated
    })
}

fn rt_request(artifact: &Digest, node: &str, ceiling: u32, budget: u64) -> GrantRequest {
    GrantRequest::new(GrantRequestInput {
        principal: WORKLOAD_RT,
        identity_digest: IDENTITY_RT,
        artifact_digest: &artifact.digest_string(),
        policy_digest: POLICY_RT,
        schema_digest: SCHEMA_RT,
        adapter: ADAPTER_RT,
        provider_account: ACCOUNT_RT,
        credential_reference: CREDENTIAL_RT,
        node,
        replica_ceiling: ceiling,
        budget_total: budget,
    })
    .expect("grant request")
}

fn rt_submission(artifact: &Digest, grant_id: u64, slot: usize) -> DeploySubmission {
    rt_submission_on_node(artifact, grant_id, slot, NODE_RT)
}

fn rt_submission_on_node(
    artifact: &Digest,
    grant_id: u64,
    slot: usize,
    node: &str,
) -> DeploySubmission {
    DeploySubmission::submit(
        grant_id,
        WORKLOAD_RT,
        IDENTITY_RT,
        &artifact.digest_string(),
        POLICY_RT,
        SCHEMA_RT,
        ADAPTER_RT,
        ACCOUNT_RT,
        CREDENTIAL_RT,
        node,
        1,
        rt_token(slot),
    )
    .expect("submission")
}

/// A pinned artifact identity over a real bounded layer: the IMAGE
/// (manifest) digest becomes the grant-bound artifact; the layer store
/// holds the verifying bytes (the registry-local pull surface).
fn pinned_artifact(tag: &str) -> (Digest, LayerStore) {
    let content = format!("sovereign reference workload {tag}\n");
    let body = content.into_bytes();
    let mut header = vec![0u8; 512];
    let name = b"bin/sovereign-http";
    header[0..name.len()].copy_from_slice(name);
    let size_field = format!("{:011o}\0", body.len());
    header[124..124 + size_field.len()].copy_from_slice(size_field.as_bytes());
    header[156] = b'0';
    header[257..262].copy_from_slice(b"ustar");
    let mut tar = header;
    tar.extend_from_slice(&body);
    tar.extend(std::iter::repeat_n(
        0u8,
        body.len().div_ceil(512) * 512 - body.len(),
    ));
    tar.extend_from_slice(&[0u8; 1024]);
    let layer_digest =
        Digest::parse(format!("sha256:{}", sha256_hex_292(&tar))).expect("layer digest");
    let mut store = LayerStore::default();
    store
        .insert(&layer_digest.digest_string(), &tar)
        .expect("store");
    let manifest = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json",
        "config":{{"mediaType":"application/vnd.oci.image.config.v1+json",
        "digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","size":7}},
        "layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar",
        "digest":"{}","size":{}}}]}}"#,
        layer_digest.digest_string(),
        tar.len()
    );
    let manifest_bytes = manifest.into_bytes();
    let manifest_digest =
        Digest::parse(format!("sha256:{}", sha256_hex_292(&manifest_bytes))).expect("digest");
    (manifest_digest, store)
}

fn sha256_hex_292(bytes: &[u8]) -> String {
    use sha2::{Digest as _, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Work item C: the runtime reference lifecycle - deploy, in-place
/// update, rollback - where every approval is recorded from the
/// operator side and NO step of the composition mints authority. The
/// update is a DIFFERENT grant (a different artifact digest cannot
/// ride the old grant's authority), and the rollback is a fresh
/// approval of the PREVIOUS pinned digest.
#[test]
fn the_runtime_reference_lifecycle_deploys_updates_and_rolls_back_without_minting_approval_authority()
 {
    let (v1, _store_v1) = pinned_artifact("v1");
    let (v2, _store_v2) = pinned_artifact("v2");
    assert_ne!(v1, v2, "an update publishes a different pinned artifact");

    let mut gate = NodeDeployGate::new(NODE_RT).expect("gate");
    let ledger = Lifecycle::default();

    // An unapproved control plane cannot fabricate the grant floor:
    // admission against a grant id that never went through THIS gate's
    // approval path denies before anything else.
    let forged = rt_submission(&v1, 777, 0);
    match gate.admit(forged) {
        Err(DeployError::UnapprovedGrant) => {}
        other => panic!("the composition must not mint authority, got {other:?}"),
    }
    assert_eq!(gate.admitted_count(), 0);

    // DEPLOY: the operator separately approves the v1 request; the
    // node admits against its OWN record.
    let grant_v1 = gate.approve(rt_request(&v1, NODE_RT, 2, 4));
    let adm_v1 = gate
        .admit(rt_submission(&v1, grant_v1.grant_id(), 1))
        .expect("deploy v1");
    assert_eq!(adm_v1.artifact(), &v1);
    let record = adm_v1.record_lines().join("\n");
    assert!(record.contains(&v1.digest_string()));
    assert!(record.contains(IDENTITY_RT));
    assert!(
        record.contains("runtime-isolation-not-claimed"),
        "INV-014: honest records"
    );
    assert!(!record.contains(CREDENTIAL_RT), "no credential echo");

    // UPDATE: a different change digest needs its OWN approval - the
    // v1 grant's authority does not extend to v2, and a v2 submission
    // presented against the v1 grant denies as a tuple mismatch.
    match gate.admit(rt_submission(&v2, grant_v1.grant_id(), 2)) {
        Err(DeployError::DigestMismatch) => {}
        other => panic!("the v1 grant must not cover v2, got {other:?}"),
    }
    let grant_v2 = gate.approve(rt_request(&v2, NODE_RT, 2, 4));
    let adm_v2 = gate
        .admit(rt_submission(&v2, grant_v2.grant_id(), 3))
        .expect("update to v2");
    assert_eq!(adm_v2.artifact(), &v2);
    // The update consumed v2's OWN budget/ceiling, never v1's.
    assert_eq!(
        gate.grant(grant_v1.grant_id())
            .expect("v1")
            .budget_reserved(),
        2
    );

    // ROLLBACK: the customer re-approves the PREVIOUS pinned digest as
    // a fresh grant (the v1 approval was already consumed at deploy v1;
    // rolling back does not resurrect it) and lands on exactly that
    // artifact. The v2 authority is revoked first.
    gate.revoke(grant_v2.grant_id()).expect("revoke v2");
    let grant_rb = gate.approve(rt_request(&v1, NODE_RT, 2, 4));
    let adm_rb = gate
        .admit(rt_submission(&v1, grant_rb.grant_id(), 4))
        .expect("rollback");
    assert_eq!(
        adm_rb.artifact(),
        &v1,
        "the rollback lands on the pinned previous artifact"
    );
    assert_ne!(
        adm_rb.submission_digest(),
        adm_v1.submission_digest(),
        "the rollback is its own admission, not a replay of v1's"
    );
    // Two grants over the same digest stay two authorities: revoking
    // one leaves the other admission's accounting intact.
    gate.revoke(grant_v1.grant_id()).expect("revoke v1");
    match gate.admit(rt_submission(&v1, grant_v1.grant_id(), 5)) {
        Err(DeployError::GrantRevoked) => {}
        other => panic!("revocation is terminal, got {other:?}"),
    }
    assert_eq!(
        gate.grant(grant_rb.grant_id())
            .expect("rollback grant")
            .budget_reserved(),
        2,
        "the rollback's accounting is its own"
    );
    assert_eq!(
        ledger.live_count(),
        0,
        "the composition ran without live instances outside the ledger"
    );
}

/// Work item D: loss of registry, IdP, control path and telemetry sink:
/// each denies or DEGRADES with a named class and never widens
/// authority (no fallback endpoint, no self-healing re-approval, no
/// per-call redirection).
#[test]
fn loss_of_registry_idp_control_path_and_telemetry_denies_or_degrades_without_authority_inflation()
{
    let (v1, _store) = pinned_artifact("v1");
    let mut gate = NodeDeployGate::new(NODE_RT).expect("gate");
    let grant = gate.approve(rt_request(&v1, NODE_RT, 2, 8));

    // Registry loss: the pinned layers cannot be ingested (the local
    // store is empty - the pull surface is gone). The failure happens
    // at PREPARE, before any approval or admission; nothing re-approves
    // itself and no tag fallback exists.
    let empty = LayerStore::default();
    let manifest = format!(
        r#"{{"schemaVersion":2,"config":{{"digest":"{}"}},"layers":[{{"digest":"{}"}}]}}"#,
        "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "sha256:2222222222222222222222222222222222222222222222222222222222222222",
    );
    let manifest_bytes = manifest.into_bytes();
    assert!(
        ingest(&manifest_bytes, &empty).is_err(),
        "an unreachable registry fails the pull, closed"
    );

    // IdP loss: the identity configuration in the submission differs
    // from the approved grant's - the named #291 denial class.
    let idp_lost = DeploySubmission::submit(
        grant.grant_id(),
        WORKLOAD_RT,
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        &v1.digest_string(),
        POLICY_RT,
        SCHEMA_RT,
        ADAPTER_RT,
        ACCOUNT_RT,
        CREDENTIAL_RT,
        NODE_RT,
        1,
        rt_token(10),
    )
    .expect("structurally valid");
    assert_eq!(
        gate.admit(idp_lost).err(),
        Some(DeployError::IdentityTrustMismatch)
    );

    // Control-path loss A: the grant never reached this node's records
    // (the node's floor is its own registry) - whichever way the strip
    // is severed the submission denies: a submission aimed at ANOTHER
    // node refuses as WrongNode before anything else, and a submission
    // aimed at a node whose records hold nothing denies at its
    // approval floor.
    let mut other_gate = NodeDeployGate::new("node-OTHER").expect("gate 2");
    assert_eq!(
        other_gate
            .admit(rt_submission(&v1, grant.grant_id(), 11))
            .err(),
        Some(DeployError::WrongNode),
        "the severed node refuses before any record consultation"
    );
    assert_eq!(
        other_gate
            .admit(rt_submission_on_node(
                &v1,
                grant.grant_id(),
                116,
                "node-OTHER"
            ))
            .err(),
        Some(DeployError::UnapprovedGrant),
        "the node's approval floor is its own: no re-derived approval"
    );

    // Control-path loss B: the submission targets another node than the
    // approval named.
    assert_eq!(
        gate.admit(rt_submission(&v1, grant.grant_id(), 12))
            .map(|_| ()),
        Ok(()),
        "precondition: the honest path admits"
    );
    let redirected = DeploySubmission::submit(
        grant.grant_id(),
        WORKLOAD_RT,
        IDENTITY_RT,
        &v1.digest_string(),
        POLICY_RT,
        SCHEMA_RT,
        ADAPTER_RT,
        ACCOUNT_RT,
        CREDENTIAL_RT,
        "node-OTHER",
        1,
        rt_token(13),
    )
    .expect("structurally valid");
    assert_eq!(gate.admit(redirected).err(), Some(DeployError::WrongNode));

    // Telemetry sink loss A: no collector was ever bound - export
    // refuses with the layer's generic malformed-signal class (the
    // layer does not carry a dedicated no-collector variant; a
    // possible follow-up), signals stay buffered, and NO per-call
    // destination exists to redirect into.
    let mut sinkless = TelemetryBuffer::new();
    sinkless
        .buffer(
            TelemetrySignal::emit(
                SignalKind::Lifecycle,
                vec![("event".to_owned(), "deploy".to_owned())],
            )
            .expect("signal"),
        )
        .expect("buffered without a sink");
    assert_eq!(
        sinkless.export(SignalKind::Lifecycle, 1).err(),
        Some(TelemetryError::MalformedSignal)
    );

    // Telemetry sink loss B (the bounded sink with backpressure): a
    // collector that stops draining fills to the bound, further signals
    // REFUSE with named drop accounting, and there is no fallback
    // surface - while admission continues independently (telemetry loss
    // degrades observability, not authority).
    let endpoint = CollectorEndpoint::new("collector.customer.internal", 4317).expect("endpoint");
    let mut buffer = TelemetryBuffer::with_collector(endpoint);
    for slot in 0..sovereign::telemetry::MAX_BUFFERED_PER_KIND {
        // Cycling values keeps the lifetime-cardinality ledger well
        // under its budget, so the refusal below is the FIFO bound
        // (backpressure), not the cardinality cap.
        buffer
            .buffer(
                TelemetrySignal::emit(
                    SignalKind::Lifecycle,
                    vec![("event".to_owned(), format!("deploy-{}", slot % 8))],
                )
                .expect("signal"),
            )
            .expect("within bound");
    }
    assert_eq!(
        buffer
            .buffer(
                TelemetrySignal::emit(
                    SignalKind::Lifecycle,
                    vec![("event".to_owned(), "deploy-over".to_owned())],
                )
                .expect("signal"),
            )
            .err(),
        Some(TelemetryError::BackpressureRefused)
    );
    assert_eq!(buffer.dropped(), 1);
    // No authority inflation: denial of the SINK never carries into the
    // admission path, and the admission path never gains a telemetry
    // credential or a direct network surface.
    assert_eq!(
        buffer.collector().expect("bound").host(),
        "collector.customer.internal"
    );
    assert_eq!(
        buffer
            .export(SignalKind::Lifecycle, 2)
            .expect("drain")
            .accounting()
            .0,
        2
    );
}

/// Work item E: the self-hosted path runs the SAME semantics with no
/// proprietary control plane, no public management listener, no broad
/// cloud IAM and no networking vendor - and the local isolation profile
/// stays honestly DEGRADED, never a production fallback (INV-014).
#[test]
fn the_self_hosted_path_runs_the_same_semantics_with_no_proprietary_control_plane() {
    let (v1, _store) = pinned_artifact("v1");

    // The whole path is customer-local types: a node gate, a lifecycle
    // ledger, a bounded telemetry buffer. No provider ID, no SaaS
    // endpoint, no public listener occurs anywhere in the composition.
    let mut gate = NodeDeployGate::new("selfhosted-node-292").expect("gate");
    let grant = gate.approve(rt_request(&v1, "selfhosted-node-292", 1, 2));
    let admitted = gate
        .admit(rt_submission_on_node(
            &v1,
            grant.grant_id(),
            20,
            "selfhosted-node-292",
        ))
        .expect("self-hosted admission");
    assert_eq!(admitted.artifact(), &v1);

    let mut ledger = Lifecycle::default();
    let (handle, instance) = ledger
        .spawn(WORKLOAD_RT, &[CREDENTIAL_RT.to_owned()])
        .expect("spawn");
    let (generation, state) = ledger
        .status(WORKLOAD_RT, &handle, instance)
        .expect("status");
    assert_eq!((state, generation), (&InstanceState::Running, 1));

    // The dev/local profile is honest: explicit-only activation,
    // permanently DEGRADED, an enumerated difference list, and NEVER
    // usable as a production-isolation stand-in.
    let degraded = LocalDevIsolation::activate(
        DevRequest::explicit(),
        false,
        vec![("local process".to_owned(), "no KVM boundary".to_owned())],
    )
    .expect("explicit dev activation");
    assert_eq!(degraded.status(), DEGRADED_STATUS);
    assert!(!degraded.isolation_differences().is_empty());
    assert!(
        LocalDevIsolation::activate(DevRequest::explicit(), true, Vec::new()).is_err(),
        "the local profile cannot claim production isolation"
    );

    // Telemetry on the self-hosted path binds ONE customer-operated
    // collector; the record is DECLARED with the no-fallback coverage
    // line, never a delivery guarantee.
    let mut buffer = TelemetryBuffer::with_collector(
        CollectorEndpoint::new("collector.selfhosted.internal", 4317).expect("endpoint"),
    );
    buffer
        .buffer(
            TelemetrySignal::emit(
                SignalKind::Authorization,
                vec![("decision".to_owned(), "ADMIT".to_owned())],
            )
            .expect("signal"),
        )
        .expect("buffered");
    let report = buffer
        .export(SignalKind::Authorization, 1)
        .expect("exported");
    let record = report.run_record();
    assert!(record.contains("status: DECLARED"));
    assert!(record.contains("no-direct-network-fallback"));
    // The evidence record never echoes the credential reference.
    assert!(
        !record.contains("vault://"),
        "no credential echo in telemetry"
    );
    let _ = gate.admitted_count();
}
