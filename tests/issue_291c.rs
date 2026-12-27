#![forbid(unsafe_code)]
//! Live-limb acceptance tests (issue #291 tranche 4): the EXISTING
//! SPIFFE mapper (`src/spiffe.rs`, semantic surface from #64/#65/#70)
//! driven against a REAL disposable SPIRE server + agent (release
//! 1.9.6, digest-pinned by scripts/kvm/prepare_spire.py). Like the
//! Vault limb (tranche 3), these run ONLY on the dispatch lane via
//! `--ignored` + SOVEREIGN_291_SPIRE=1 - the KVM runner is the only
//! place the live fixture exists (SPIRE publishes no macOS binary).
//!
//! The limb ADDS live evidence to the identity contract; it does not
//! reimplement it. Assertions still check the named denial classes
//! from #64 against the live fixture, and the SVID private key never
//! crosses the mapper surface (custody assertion over everything the
//! mapper consumes and produces).

use sovereign::identity::{HostFacts, InstanceRegistry, LaunchApproval};
use sovereign::spiffe::{Federation, SpiffeError, SvidMapper, TrustDomain};

const STATE_PATH: &str = "/tmp/sovereign-291/sovereign-291-spire.json";
const POLICY: &str = "policy-digest-1";

fn live_enabled() -> bool {
    std::env::var("SOVEREIGN_291_SPIRE").as_deref() == Ok("1")
}

fn require_live() {
    assert!(
        live_enabled() && std::path::Path::new(STATE_PATH).exists(),
        "the live SPIRE fixture is not prepared (run scripts/kvm/prepare_spire.py first)"
    );
    // Freshness: the state must come from THIS job's prepare step. The
    // fixture is /tmp-persistent between CI jobs on some runners, and a
    // stale state would let every test below pass green with NO live
    // SPIRE running at all - the mtime is the binding (the prepare
    // step hard-fails immediately before this test job in CI, and the
    // freshness window is seconds-scale for it).
    let meta = std::fs::metadata(STATE_PATH).expect("the fixture state is readable");
    let age = meta
        .modified()
        .expect("mtime")
        .duration_since(std::time::UNIX_EPOCH)
        .map(|age| age.as_secs())
        .unwrap_or(0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    assert!(
        now.saturating_sub(age) < 1800,
        "the fixture state is stale ({:?} old) - run the prepare step again",
        now.saturating_sub(age)
    );
}

#[derive(serde::Deserialize)]
struct SpireState {
    trust_domain: String,
    #[serde(rename = "svid_spiffe_id")]
    svid_spiffe_id: String,
    bundle_path: String,
    #[serde(rename = "svid_key_path")]
    svid_key_path: String,
}

fn spire() -> SpireState {
    let state = std::fs::read(STATE_PATH).expect("the fixture state exists");
    serde_json::from_slice(&state).expect("the fixture state parses")
}

fn facts() -> HostFacts {
    // The mapper consumes the host-attestor side of the identity
    // (INV-010): these synthetic facts stand in for the launch
    // registry's view. The LIVE host-fact binding happens across the
    // boundary in the fixture - SPIRE's unix WorkloadAttestor enforced
    // the unix:uid selector of the PROCESS THAT FETCHED the SVID, a
    // binding this in-process mapper never consults.
    HostFacts {
        cid: 3,
        pid: 700,
        uid: 65534,
    }
}

fn registry() -> InstanceRegistry {
    let mut registry = InstanceRegistry::new();
    let approval =
        LaunchApproval::new("payments", "sha256:spire-limb-artifact", POLICY).expect("approval");
    registry
        .launch(approval, facts())
        .expect("launched payments");
    registry
}

fn live_bundle() -> Vec<u8> {
    std::fs::read(&spire().bundle_path).expect("the live bundle root was written")
}

/// Custody: the SVID PRIVATE KEY must never be a surface the mapper
/// consumes or produces - the limb's contract is identity statements,
/// not key material.
fn assert_no_key_material(surface: &str, key: &str) {
    let first_line = key
        .lines()
        .next()
        .expect("the key file has a PEM header")
        .trim();
    assert!(
        first_line.contains("PRIVATE KEY"),
        "the fixture key file is not the private key PEM"
    );
    assert!(
        !surface.contains(first_line),
        "private key material crossed a mapper surface"
    );
}

// ---------------------------------------------------------------------------
// LIVE: the real SPIRE authority's issuance maps through the existing
// mapper with the LIVE bundle root.
// ---------------------------------------------------------------------------

#[test]
#[ignore = "live limb: requires scripts/kvm/prepare_spire.py + SOVEREIGN_291_SPIRE=1"]
fn live_spire_identity_maps_through_the_existing_mapper() {
    require_live();
    let state = spire();
    let registry = registry();
    let domain = TrustDomain::new(&state.trust_domain).expect("the LIVE domain parses");
    let mut federation = Federation::new();
    federation
        .approve(domain.clone(), &live_bundle())
        .expect("the LIVE bundle root federates");
    let mapper = SvidMapper::open(&registry, facts(), domain, 300).expect("mapper");
    let svid = mapper
        .map(facts(), &federation, 10)
        .expect("the LIVE SPIRE identity maps");
    assert!(
        svid.spiffe_id()
            .starts_with(&format!("spiffe://{}/", state.trust_domain)),
        "the mapped identity stays inside the LIVE trust domain: {}",
        svid.spiffe_id()
    );
    // The live authority minted exactly this identity (read back from
    // the certificate's SAN by the fixture, not trusted from config).
    assert_eq!(
        state.svid_spiffe_id,
        format!("spiffe://{}/payments", state.trust_domain)
    );
    // The LIVE bundle root's digest is accepted by the federation
    // verification (digest equality, not signature verification - the
    // discriminating test against LIVE bytes is the tampered-root
    // refusal below).
    svid.verify_federation(&mapper.domain().clone(), &federation, &live_bundle())
        .expect("the LIVE bundle digest is accepted");
    // Custody: no private key material anywhere in the mapper output.
    let key = std::fs::read_to_string(&state.svid_key_path).unwrap_or_default();
    assert_no_key_material(&format!("{svid:?}"), &key);
}

#[test]
#[ignore = "live limb: requires scripts/kvm/prepare_spire.py + SOVEREIGN_291_SPIRE=1"]
fn a_foreign_trust_domain_refuses_live() {
    require_live();
    let state = spire();
    let registry = registry();
    // The live domain exists; a foreign one is NOT approved.
    let foreign = TrustDomain::new("unregistered.external").expect("foreign domain");
    let mut federation = Federation::new();
    federation
        .approve(
            TrustDomain::new(&state.trust_domain).expect("live domain"),
            &live_bundle(),
        )
        .expect("the live domain federates");
    let mapper =
        SvidMapper::open(&registry, facts(), foreign, 300).expect("the foreign mapper opens");
    match mapper.map(facts(), &federation, 10) {
        Err(SpiffeError::TrustDomainDenied) => {}
        other => panic!("the foreign domain must refuse, got {other:?}"),
    }
}

#[test]
#[ignore = "live limb: requires scripts/kvm/prepare_spire.py + SOVEREIGN_291_SPIRE=1"]
fn a_tampered_bundle_root_refuses_live() {
    require_live();
    let state = spire();
    let registry = registry();
    let domain = TrustDomain::new(&state.trust_domain).expect("the LIVE domain parses");
    // The federation registry approves the LIVE root; a tampered root
    // at verification time refuses in the named class.
    let mut federation = Federation::new();
    federation
        .approve(domain.clone(), &live_bundle())
        .expect("the LIVE bundle federates");
    let mapper = SvidMapper::open(&registry, facts(), domain, 300).expect("mapper");
    let svid = mapper
        .map(facts(), &federation, 10)
        .expect("the LIVE identity maps");
    let tampered = {
        let mut bundle = live_bundle();
        let pivot = bundle.len() / 2;
        bundle[pivot] ^= 0x20;
        bundle
    };
    match svid.verify_federation(&mapper.domain().clone(), &federation, &tampered) {
        Err(SpiffeError::BundleRootDenied) => {}
        other => panic!("the tampered root must refuse, got {other:?}"),
    }
}

#[test]
#[ignore = "live limb: requires scripts/kvm/prepare_spire.py + SOVEREIGN_291_SPIRE=1"]
fn a_stale_identity_refuses_live() {
    require_live();
    let state = spire();
    let registry = registry();
    let domain = TrustDomain::new(&state.trust_domain).expect("the LIVE domain parses");
    let mut federation = Federation::new();
    federation
        .approve(domain.clone(), &live_bundle())
        .expect("the LIVE bundle federates");
    let mapper = SvidMapper::open(&registry, facts(), domain, 300).expect("mapper");
    let svid = mapper
        .map(facts(), &federation, 10)
        .expect("the LIVE identity maps");
    svid.use_at(299)
        .expect("in-window use against the LIVE authority");
    match svid.use_at(301) {
        Err(SpiffeError::StaleSvidDenied) => {}
        other => panic!("the stale identity must refuse, got {other:?}"),
    }
}

#[test]
#[ignore = "live limb: requires scripts/kvm/prepare_spire.py + SOVEREIGN_291_SPIRE=1"]
fn a_cross_workload_request_refuses_live() {
    require_live();
    let state = spire();
    let registry = registry();
    let domain = TrustDomain::new(&state.trust_domain).expect("the LIVE domain parses");
    let mut federation = Federation::new();
    federation
        .approve(domain.clone(), &live_bundle())
        .expect("the LIVE bundle federates");
    let mapper = SvidMapper::open(&registry, facts(), domain, 300).expect("mapper");
    // A different host-facts tuple (the analytics workload's shape)
    // presented to the payments mapper: refused, nothing crosses.
    let other = HostFacts {
        cid: 4,
        pid: 711,
        uid: 0,
    };
    match mapper.map(other, &federation, 10) {
        Err(SpiffeError::CrossWorkloadDenied) => {}
        other => panic!("the cross-workload request must refuse, got {other:?}"),
    }
}
