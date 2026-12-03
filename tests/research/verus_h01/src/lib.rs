#![cfg_attr(not(feature = "verus"), allow(dead_code))]
//! Work item H01 spike: the STABLE AUTHORITY FRAGMENT named for a
//! Verus theorem, with the assumptions explicit.
//!
//! THE NAMED THEOREM (the only fragment proposed for proof):
//! `tightened_match_is_contained` — for the compiled exact-resource
//! matcher over byte-bounded constraints, a tightened limit admits a
//! STRICT SUBSET of the loose limit's admitted request set:
//!
//! ```verbatim
//! proof fn tightened_match_is_contained(
//!     loose: u64, tight: u64, value: i64
//! )
//!     requires
//!         tight < loose,          // the tightening direction
//!         loose <= u64::MAX,      // the compiled range
//!     ensures
//!         admits(value, tight) ==> admits(value, loose),
//!         !admits(value, tight) <== value >= loose,
//! {}
//! ```
//! with `admits(value, limit) == value <= limit` as the SPEC of the
//! compiled comparison (src/compile.rs's `context.{field} <= limit`
//! clause). The EXTERNAL assumptions the proof relies on (named, per
//! the issue):
//! - the spec `admits` corresponds to the COMPILED cedar clause —
//!   verified differentially by tests/issue_022's subset gate, not by
//!   Verus itself;
//! - the fragment covers ONLY MaxRequestBytes/MaxResponseBytes byte
//!   comparison; unknown constraint kinds are OUTSIDE the fragment
//!   (the mirror refuses to extend it — see the python mirror);
//! - the round-trip through JSON encoding is NOT in the fragment.
//!
//! VERUS-IS-ABSENT: the verus toolchain is not installed on this
//! workspace (like cargo-kani in #080); the proofs are gated on the
//! toolchain's own feature and never compile in the main build. The
//! toolchain ships as GitHub release binaries driving a pinned rustc
//! as a wrapper — the crates.io "verus" package is a placeholder, not
//! the toolchain.
//!
//! SPEC NOTE: the lib spec adds a non-negative conjunct the compiled
//! clause does not carry — immaterial to the theorem, and the
//! compiled clause stays gated by the #022 differential check.

/// The SPEC of the compiled comparison (mirror of src/compile.rs).
pub fn admits(value: i64, limit: u64) -> bool {
    value >= 0 && value <= limit as i64
}

/// The compile clause itself for reference (what Verus would link).
pub fn compiled_clause(value: i64, limit: u64) -> bool {
    value <= limit as i64
}
