#![forbid(unsafe_code)]
//! Acceptance tests for issue #74 / work item 074: the AWS BYOC
//! reference architecture — node-initiated management, private
//! services, approval separation, IAM federation and failure
//! recovery, with no public management surface.

use std::fs;
use std::path::Path;

fn doc() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/enterprise/aws-byoc.md");
    fs::read_to_string(path).expect("the BYOC document exists")
}

// ---------------------------------------------------------------------------
// The architecture sections exist with the required content.
// ---------------------------------------------------------------------------

#[test]
fn the_ownership_model_is_documented() {
    let doc = doc();
    assert!(doc.contains("# AWS BYOC reference architecture"));
    assert!(doc.contains("## Ownership model"));
    // The plane table: customer-owned infrastructure and the
    // Sovereign-side approval ledger.
    assert!(doc.contains("| Nodes, VPC, registry | THE CUSTOMER |"));
    assert!(doc.contains("Control API + approvals | Sovereign"));
    assert!(
        doc.contains("The control plane holds NO customer IAM principal and NO long-lived\n"),
        "the no-customer-credential rule is stated",
    );
    assert!(
        doc.contains("customer infrastructure holds no\nSovereign approval authority"),
        "the approval-separation ownership is stated",
    );
}

#[test]
fn node_initiated_management_and_private_boundaries_are_rules() {
    let doc = doc();
    assert!(doc.contains("Node-initiated management."));
    assert!(doc.contains("the control plane NEVER\n   dials in"));
    assert!(doc.contains("no default public SSH"));
    assert!(doc.contains("no public management\n   endpoint"));
    // The guest boundaries chain the concrete modules.
    assert!(doc.contains("#068/#069)"));
    assert!(doc.contains("Guest membership in\n   any provider tailnet is structurally absent"));
    assert!(doc.contains("REACHABILITY is a runtime rule not claimed as implemented here"));
    assert!(doc.contains("the #071 guest surface denies by"));
}

#[test]
fn approval_separation_is_cross_referenced_to_the_enforcing_modules() {
    let doc = doc();
    assert!(doc.contains("## Approval separation (INV-006/007)"));
    // The build plane carries no runtime authority.
    assert!(doc.contains("grants no runtime authority"));
    // The approval is independent from scheduler/build/roles.
    assert!(doc.contains("NOT the scheduler, NOT the build, NOT an IdP"));
    assert!(doc.contains("carry `no-approval-authority-"));
    assert!(doc.contains("applies nothing (#066)"));
    // The node re-checks at admission (the #58 semantics).
    assert!(doc.contains("re-checks every tuple at admission (#58)"));
    // The audit references have honest cross-references.
    assert!(doc.contains("(#61) and the deployment gate is the node"));
}

#[test]
fn iam_is_federated_temporary_and_empty_for_guests() {
    let doc = doc();
    assert!(doc.contains("## IAM: federated, temporary, host-side"));
    assert!(doc.contains("exchange web identities for short-lived roles under\n  the customer's federation policy (#071)"));
    assert!(doc.contains("Guest workloads NEVER receive IAM credentials"));
    assert!(doc.contains("(INV-003)"));
    assert!(doc.contains("no metadata\n  fallback exists"));
    assert!(doc.contains("wildcard ARNs refuse"));
}

#[test]
fn failure_recovery_fails_closed() {
    let doc = doc();
    assert!(doc.contains("## Failure recovery (INV-005 fail-closed)"));
    for row in [
        "Control API unreachable",
        "Registry unreachable",
        "Provisioner ACL/grant expiry",
        "IdP outage",
        "STS/federation outage",
    ] {
        assert!(doc.contains(row), "recovery row {row:?} missing");
    }
    assert!(doc.contains("last-known-good"));
    assert!(doc.contains("no mutable-tag fallback (#050)"));
    assert!(!doc.contains("fallback to the internet"));
    // Negative tripwires (the fresh-review LOW-4: the standing-text
    // pins cannot catch a POLICY REVERSAL BY ADDITION — these deny
    // the evasion phrasings).
    for tripwire in [
        "unless the customer opts in",
        "opt-in public",
        "can be made public",
        "enabled by default",
        "public SSH is fine",
        "management endpoint is public",
    ] {
        assert!(!doc.contains(tripwire), "tripwire {tripwire:?} present");
    }
    // The summary line holds the fail-closed rule.
    assert!(doc.contains("no outage ever\nwidens authority"));
}

// ---------------------------------------------------------------------------
// INV-014 classification and the UNSUPPORTED list.
// ---------------------------------------------------------------------------

#[test]
fn the_citation_key_is_declared() {
    let doc = doc();
    // The fresh-review MEDIUM-2: post-062 citations are zero-padded
    // work items, and the divergence is declared.
    assert!(doc.contains("CITATION KEY: `#0NN` names the"));
    assert!(doc.contains(
        "diverge at work item 063 and
later"
    ));
    assert!(!doc.contains("(#66 Terraform)") && !doc.contains("(#57, #67's"));
}

#[test]
fn the_outage_row_is_classified_as_a_bootstrap_gap() {
    let doc = doc();
    // The fresh-review MEDIUM-1: the last-known-good cell is DECLARED
    // (bootstrap gap), never presented as an implemented guarantee.
    assert!(doc.contains("DECLARED (bootstrap gap): no runtime continuity is implemented"));
    assert!(doc.contains("it never claims the workload runs (INV-014)"));
    // The summary splits the two postures.
    assert!(doc.contains("RUNTIME-TABLE concern (DECLARED, bootstrap gap)"));
}

#[test]
fn the_classification_is_honest() {
    let doc = doc();
    assert!(doc.contains("Status (INV-014): the architecture is DECLARED as the operating\n"));
    assert!(doc.contains("a live AWS deployment is\nUNKNOWN until a consumer implements it"));
    assert!(doc.contains("## What never happens (INV-014: UNSUPPORTED)"));
    for unsupported in [
        "A public management endpoint or SSH surface by default",
        "Guests receiving credentials, membership, or ambient network",
        "An approval minted by CI, Terraform, or an operator role",
        "A route widening after the configured approval",
        "Control-plane access to customer IAM principals",
    ] {
        assert!(
            doc.contains(unsupported),
            "UNSUPPORTED {unsupported:?} missing"
        );
    }
}
