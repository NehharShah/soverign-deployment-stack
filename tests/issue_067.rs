#![forbid(unsafe_code)]
//! Acceptance tests for issue #69 / work item 067: the documented
//! generic CI and GitHub Actions deployment workflow — the stage
//! chain, least-privilege permissions, the independent approval gate,
//! digest-only deployment and the untrusted-PR boundaries are all
//! STATICALLY PINNED against the reference documents.

use std::fs;
use std::path::Path;

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn read(path: &str) -> String {
    fs::read_to_string(repo_root().join(path)).expect("the reference document exists")
}

// ---------------------------------------------------------------------------
// The six-stage chain exists, in order, in both documents.
// ---------------------------------------------------------------------------

#[test]
fn the_stage_chain_is_present_and_ordered() {
    let doc = read("docs/enterprise/ci-deployment.md");
    // The ordered chain build -> sign -> sbom -> validate -> approve ->
    // deploy (the heading orders the stages).
    let mut positions = Vec::new();
    for stage in ["**Build (", "**Sign (", "**SBOM (", "**Validate (", "**Approve (", "**Deploy ("] {
        let position = doc.find(stage).unwrap_or_else(|| panic!("stage {stage:?} missing from the contract"));
        positions.push(position);
    }
    let mut sorted = positions.clone();
    sorted.sort_unstable();
    assert_eq!(positions, sorted, "the stages appear in pipeline order");
}

#[test]
fn the_reference_workflow_carries_the_stage_chain() {
    let workflow = read("docs/enterprise/github-actions-deploy.reference.yml");
    for stage in [
        "Build the image",
        "Keyless-sign the image digest",
        "Generate and publish the SBOM",
        "Validate provenance",
        "Deploy the approved digest",
    ] {
        assert!(workflow.contains(stage), "stage {stage:?} missing from the reference");
    }
    // The digest output is an immutable sha256 (no tags).
    assert!(workflow.contains("sha256sum"));
    assert!(workflow.contains("artifact_digest"));
}

// ---------------------------------------------------------------------------
// The approval gate separates build from deploy; no self-approval path.
// ---------------------------------------------------------------------------

#[test]
fn the_approval_gate_separates_build_from_deploy() {
    let workflow = read("docs/enterprise/github-actions-deploy.reference.yml");
    // The deploy job needs the verify job AND the environment gate,
    // and deploys only on pushes to main (never on pull_request).
    assert!(workflow.contains("needs: verify"));
    assert!(workflow.contains("name: production"));
    assert!(workflow.contains("if: github.event_name == 'push' && github.ref == 'refs/heads/main'"));
    // The sign/provenance commentary states signing is NOT an approval.
    assert!(workflow.contains("keyless signing"));
    let doc = read("docs/enterprise/ci-deployment.md");
    assert!(doc.contains("never an approval"));
    assert!(doc.contains("path to self-approval: no workflow token"));
    // Signing signs the DIGEST — an immutable identity, not a "done"
    // verdict.
}

#[test]
fn least_privilege_permissions_per_job_never_top_level() {
    let workflow = read("docs/enterprise/github-actions-deploy.reference.yml");
    // No top-level default permissions block (permission text appears
    // only inside jobs, in the permissions: stanzas).
    let top_level_only = "permissions:\njobs:";
    assert!(!workflow.contains(top_level_only));
    // The verify job's scopes are exactly the three named ones.
    let verify = workflow
        .split("jobs:")
        .nth(1)
        .expect("jobs section")
        .split("approve-and-deploy:")
        .next()
        .expect("verify job")
        .to_owned();
    for scope in [
        "contents: read",
        "id-token: write",
        "packages: write",
    ] {
        assert!(verify.contains(scope), "verify missing {scope:?}");
    }
    // The deploy job carries ONLY contents:read (the credential is the
    // environment secret, not a token scope).
    let deploy = workflow
        .split("approve-and-deploy:")
        .nth(1)
        .expect("deploy job")
        .split("steps:")
        .next()
        .expect("deploy header")
        .to_owned();
    assert!(deploy.contains("contents: read"));
    assert!(!deploy.contains("packages: write"));
    assert!(!deploy.contains("id-token: write"));
}

#[test]
fn untrusted_prs_never_reach_deployment_or_its_credentials() {
    let workflow = read("docs/enterprise/github-actions-deploy.reference.yml");
    // pull_request_target is structurally absent from the reference.
    assert!(!workflow.contains("pull_request_target"));
    // The reference explicitly bans it in prose.
    let doc = read("docs/enterprise/ci-deployment.md");
    assert!(doc.contains("`pull_request_target`"));
    assert!(doc.contains("BANNED"));
    // pull_request events reach build only: the deploy step is gated
    // to push on main (pinned by the first test); the reference states
    // NO deployment secret exists in the PR context.
    assert!(doc.contains("deployment secret exists in that context"));
    // The deploy credential is an environment secret, never a PR
    // surface, and never echoed.
    let workflow_secret = read("docs/enterprise/github-actions-deploy.reference.yml");
    assert!(workflow_secret.contains("secrets.CANONICAL_DEPLOY_TOKEN"));
    // Count: the token is referenced EXACTLY ONCE (only the deploy
    // job's env).
    assert_eq!(
        workflow_secret.matches("CANONICAL_DEPLOY_TOKEN").count(),
        2, // the env name + the value reference
        "the deployment credential appears only in the deploy job's env"
    );
}

#[test]
fn digest_only_deployment_and_honest_classification() {
    let doc = read("docs/enterprise/ci-deployment.md");
    // Mutable tags are structurally refused downstream.
    assert!(doc.contains("structurally refused downstream"));
    // INV-014 classification present: DECLARED / ENFORCED / UNKNOWN /
    // UNSUPPORTED all named, with live behavior UNKNOWN.
    for classification in ["DECLARED", "ENFORCED", "UNKNOWN", "UNSUPPORTED"] {
        assert!(doc.contains(classification), "classification {classification:?} missing");
    }
    assert!(doc.contains("UNKNOWN until a consumer adopts the"));
    // INV-015: the shell pipeline is the generic twin (no provider
    // required).
    assert!(doc.contains("Generic shell pipeline"));
}
