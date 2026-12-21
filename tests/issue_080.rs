#![forbid(unsafe_code)]
//! Acceptance tests for issue #80 / work item 080: the Kani
//! feasibility spike — the SMALL mirror of the #019 constraint
//! arithmetic, the WEAKENED variants that produce counterexamples, and
//! the exhaustive bounded control that pins the mirror's verdict. The
//! Kani proofs themselves are toolchain-gated (docs/evidence/080.md);
//! these tests run the exhaustive-equivalent control host-only.

use std::fs;
use std::path::Path;

/// The inlined mirror of `tests/research/kani/src/lib.rs::admitted`.
fn admitted(request_bytes: Option<u64>, limit: u64) -> bool {
    match request_bytes {
        Some(bytes) => bytes <= limit,
        None => false,
    }
}

/// Weakened A: absent auto-passes.
fn weakened_absent_passes(request_bytes: Option<u64>, limit: u64) -> bool {
    match request_bytes {
        Some(bytes) => bytes <= limit,
        None => true,
    }
}

/// Weakened B: strict `<`.
fn weakened_strict_lt(request_bytes: Option<u64>, limit: u64) -> bool {
    match request_bytes {
        Some(bytes) => bytes < limit,
        None => false,
    }
}

/// Weakened C: prefix skip.
fn weakened_prefix_skip(request_bytes: Option<u64>, limit: u64, trusted: bool) -> bool {
    if trusted {
        return true;
    }
    admitted(request_bytes, limit)
}

// ---------------------------------------------------------------------------
// The exhaustive bounded control (the Kani-equivalent on the same
// domain: bytes and limits both 0..=255).
// ---------------------------------------------------------------------------

#[test]
fn the_exhaustive_control_pins_the_mirror_on_the_bounded_domain() {
    let mut checked = 0usize;
    for session_bytes in 0u64..=255 {
        for limit in 0u64..=255 {
            // The reference semantics: an upper bound is an upper
            // limit; an absent field DENIES. LIMIT-0 rows are toy-
            // domain rows the production constraint can't express
            // (NonZeroU64) — counted, but the mirror rule is uniform.
            let reference = (session_bytes as u128) <= (limit as u128);
            assert_eq!(
                admitted(Some(session_bytes), limit),
                reference,
                "the mirror drifted at bytes={session_bytes} limit={limit}"
            );
            checked += 1;
        }
    }
    // The None arm: absent ALWAYS denies for every limit (the
    // DECLARATION semantics — out of scope for the connector layer's
    // None polarity, per the layer disclosure in the spike crate).
    for limit in 0u64..=255 {
        assert!(!admitted(None, limit), "absent denied at limit={limit}");
        checked += 1;
    }
    assert_eq!(checked, 65536 + 256, "the exhaustive domain size");
}

// ---------------------------------------------------------------------------
// The weakened variants MUST produce counterexamples.
// ---------------------------------------------------------------------------

#[test]
fn the_weakened_variants_produce_counterexamples() {
    // Variant A (absent auto-passes): counterexamples are ALL the
    // None cases, recorded in their real shape (the absent request,
    // the limit).
    let counterexamples: Vec<(Option<u64>, u64)> = (0u64..=255)
        .flat_map(|limit| {
            if weakened_absent_passes(None, limit) != admitted(None, limit) {
                vec![(None, limit)]
            } else {
                vec![]
            }
        })
        .collect();
    assert_eq!(
        counterexamples.len(),
        256,
        "variant A diverges everywhere on None"
    );
    assert_eq!(counterexamples[0], (None, 0));
    // Variant B (strict <): the boundary counterexample is EXACTLY
    // bytes == limit — one per limit value.
    let boundary_counterexamples: Vec<u64> = (0u64..=255)
        .filter(|limit| weakened_strict_lt(Some(*limit), *limit) != admitted(Some(*limit), *limit))
        .collect();
    assert_eq!(
        boundary_counterexamples.len(),
        256,
        "the strict-< off-by-one diverges at EVERY boundary (bytes == limit)"
    );
    assert_eq!(
        boundary_counterexamples[0], 0,
        "the smallest counterexample is the zero boundary"
    );
    // Variant C (prefix skip): EVERY trusted request bypasses every
    // limit — 256 divergences on the trusted byte 0 alone.
    let trusted_divergences = (0u64..=255)
        .filter(|bytes| weakened_prefix_skip(Some(*bytes), 10, true) != admitted(Some(*bytes), 10))
        .count();
    assert_eq!(
        trusted_divergences, 245,
        "the 11 in-limit trusted bytes stay; the rest bypass"
    );
}

// ---------------------------------------------------------------------------
// The spike harness ships with the toolchain-gated proofs and the
// INV-014-disclosed invocation.
// ---------------------------------------------------------------------------

#[test]
fn the_kani_harness_ships_gated_and_disclosed() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/research/kani");
    // The harness crate exists with the mirror and the weakened
    // variants.
    let lib = fs::read_to_string(root.join("src/lib.rs")).expect("the spike crate exists");
    assert!(lib.contains("pub fn admitted"));
    assert!(lib.contains("pub fn weakened_absent_passes"));
    assert!(lib.contains("pub fn weakened_strict_lt"));
    assert!(lib.contains("pub fn weakened_prefix_skip"));
    // The Kani proofs are present but FEATURE-GATED (the main build
    // never compiles the kani crate — the Lockfile policy holds).
    let toml = fs::read_to_string(root.join("Cargo.toml")).expect("spike manifest");
    // The FRESH-REVIEW fix: the crates.io kani package does not exist
    // (cargo-kani injects the model crate), so the dependencies table
    // is EMPTY and the spike is cargo-addressable in place via the
    // in-crate [workspace] table.
    assert!(
        toml.contains("# EMPTY by design"),
        "the dependency disclosure is present"
    );
    assert!(
        toml.contains("[workspace]"),
        "the spike is cargo-addressable in place"
    );
    // The proofs exist behind the gate with explicit assumptions.
    assert!(lib.contains("kani::proof"));
    assert!(
        lib.contains("kani::assume(limit >= 1)"),
        "the explicit assumption is recorded in the proof"
    );
    // The nightly toolchain pin is the declared assumption.
    let toolchain = fs::read_to_string(root.join("rust-toolchain.toml")).expect("toolchain pin");
    assert!(toolchain.contains("channel = \"nightly-"));
    // CRITICAL: this crate is NOT in the workspace (the main check
    // never compiles it). The workspace members list lives in the root
    // Cargo.toml.
    let root_toml = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))
        .expect("root manifest");
    assert!(
        !root_toml.contains("tests/research/kani"),
        "the spike crate must stay OUT of the workspace"
    );
    // The H01 verus spike is likewise OUT of the workspace (the
    // lockfile policy holds for the verus toolchain fork).
    assert!(
        !root_toml.contains("tests/research/verus_h01"),
        "the verus spike crate must stay OUT of the workspace"
    );
}
