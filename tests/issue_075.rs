#![forbid(unsafe_code)]
//! Acceptance tests for issue #75 / work item 075: the fully
//! self-hosted reference architecture — all required components
//! WITHOUT Sovereign SaaS or Tailscale, external endpoints disabled
//! with the deployment still intended to work, and the air-gap
//! discipline explicit.

use std::fs;
use std::path::Path;

fn doc() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/enterprise/self-hosted.md");
    fs::read_to_string(path).expect("the self-hosted document exists")
}

// ---------------------------------------------------------------------------
// Every required component has a self-hosted substitute.
// ---------------------------------------------------------------------------

#[test]
fn every_component_has_a_self_hosted_substitute() {
    let doc = doc();
    assert!(doc.contains("## Component substitutability (no Sovereign SaaS, no vendor lock)"));
    for component in [
        "Control/deployment API",
        "Artifact registry",
        "Artifact verification",
        "Identity (operators)",
        "Identity (workloads)",
        "Secrets",
        "Telemetry",
        "Connectivity",
        "IaC",
    ] {
        assert!(doc.contains(component), "component {component:?} missing");
    }
    // The enforcing surfaces are named per row.
    for surface in [
        "src/deploy.rs",
        "src/oci.rs",
        "src/oidc.rs",
        "src/spiffe.rs",
        "src/vault.rs",
        "src/telemetry.rs",
    ] {
        assert!(doc.contains(surface), "surface {surface:?} missing");
    }
    // INV-015: substitutes are demonstrated, not named.
    assert!(doc.contains("substitutability is demonstrated by the concrete alternatives"));
}

// ---------------------------------------------------------------------------
// Connectivity is optional and Tailscale is UNREQUIRED.
// ---------------------------------------------------------------------------

#[test]
fn connectivity_is_optional_and_no_vendor_is_mandatory() {
    let doc = doc();
    assert!(doc.contains("## Connectivity is OPTIONAL by construction"));
    // The #063 seed vocabulary carries no provider name.
    assert!(doc.contains("the #063 seed vocabulary carries no provider name"));
    // A deployment with NO provider routes still ADMITS (declared at
    // the policy level; the bootstrap implements no runtime).
    assert!(
        doc.contains(
            "A deployment with NO provider routes still ADMITS (#058), keeps the launch gate provider-agnostic (#054 binding)"
        )
    );
    assert!(
        doc.contains(
            "the bootstrap implements no runtime (nothing launches or isolates a workload here, INV-014)"
        )
    );
    // Tailscale UNREQUIRED, pinned in the doc language.
    assert!(doc.contains("- Tailscale specifically: UNREQUIRED."));
    assert!(doc.contains("pins this DECLARED claim in THIS DOCUMENT"));
    // And the core never names one.
    assert!(!doc.contains("the core requires Tailscale"));
}

// ---------------------------------------------------------------------------
// Air-gapped discipline: imports verified, roots rotated, expiry
// enforced, updates approved — never a TLS/signature bypass.
// ---------------------------------------------------------------------------

#[test]
fn the_air_gap_discipline_is_explicit() {
    let doc = doc();
    assert!(doc.contains("## Air-gapped discipline"));
    assert!(doc.contains("EXPLICIT import step"));
    // The composition is DECLARED (the fresh-review MEDIUM-3: each
    // gate enforced at its own acceptance; no import wiring
    // implemented here).
    for gate in [
        "MUST run the",
        "#050/#051/#052/#053 gates (digest, signature, SBOM, provenance)",
        "no import wiring is implemented",
    ] {
        assert!(doc.contains(gate), "import bound {gate:?} missing");
    }
    assert!(doc.contains("**Root rotation**: verify roots rotate through an approved,\n  digest-bound change; stale roots deny (#052 freshness)"));
    assert!(
        doc.contains("**Expiry**: exported tokens/credentials expire; expired material\n  denies")
    );
    assert!(doc.contains("**Updates**: update bundles are signed by the customer's own\n  keyholders (#061 approval), never auto-pulled"));
    // The bypass refusal.
    assert!(doc.contains("A TLS or signature bypass is NEVER an air-gap mechanism"));
}

#[test]
fn external_endpoints_disabled_still_works_and_outages_fail_closed() {
    let doc = doc();
    // The experiment's premise: Sovereign-operated domains UNAVAILABLE.
    assert!(doc.contains("Sovereign-operated domains unavailable AND without"));
    assert!(doc.contains("Sovereign-operated services do not exist in this deployment, so"));
    // No component grows a mandatory dependency on Sovereign SaaS.
    assert!(doc.contains("No component may grow a mandatory dependency on Sovereign SaaS:"));
    // Failure recovery delegates to the BYOC table.
    assert!(doc.contains("Same as the BYOC table (#074)"));
    // INV-014 classification.
    assert!(doc.contains("Status (INV-014): the architecture is DECLARED"));
    assert!(doc.contains("a live fully-self-hosted deployment is UNKNOWN"));
    assert!(doc.contains("## What never happens (INV-014: UNSUPPORTED)"));
    for unsupported in [
        "A Sovereign-operated service required for ANY core behavior",
        "A mandatory connectivity vendor or provider-specific vocabulary in the core",
        "An air-gap mechanism that bypasses TLS/signature verification",
        "Offline roots or tokens without expiry",
    ] {
        assert!(
            doc.contains(unsupported),
            "UNSUPPORTED {unsupported:?} missing"
        );
    }
    // Negative tripwires for the evasions.
    for tripwire in [
        "requires Tailscale",
        "Sovereign SaaS required",
        "auto-pulled from Sovereign domains",
    ] {
        assert!(!doc.contains(tripwire), "tripwire {tripwire:?} present");
    }
}
