//! The Kani feasibility spike (work item 080): a SMALL mirror of the
//! #019 constraint arithmetic, plus the weakened variants used to
//! demonstrate that the bounded domain CAN produce counterexamples.

/// The mirror of the declared constraint arithmetic: an upper bound is
/// an upper limit; an ABSENT field denies the edge (fail closed).
pub fn admitted(request_bytes: Option<u64>, limit: u64) -> bool {
    match request_bytes {
        Some(bytes) => bytes <= limit,
        None => false,
    }
}

/// WEAKENED variant A: the absent field auto-passes (the "constraint
/// vanishes" bug class from #019). The exhaustive control must find a
/// counterexample.
pub fn weakened_absent_passes(request_bytes: Option<u64>, limit: u64) -> bool {
    match request_bytes {
        Some(bytes) => bytes <= limit,
        None => true,
    }
}

/// WEAKENED variant B: a strict `<` instead of `<=` (an off-by-one
/// admit). The control must find the counterexample at the boundary.
pub fn weakened_strict_lt(request_bytes: Option<u64>, limit: u64) -> bool {
    match request_bytes {
        Some(bytes) => bytes < limit,
        None => false,
    }
}

/// WEAKENED variant C: a WILDCARD default — the constraint is skipped
/// for requests under a "trusted" prefix (the matcher-widening class
/// from #079). The control must find a counterexample.
pub fn weakened_prefix_skip(request_bytes: Option<u64>, limit: u64, prefix_trusted: bool) -> bool {
    if prefix_trusted {
        return true;
    }
    admitted(request_bytes, limit)
}

#[cfg(feature = "kani")]
mod proofs {
    use super::*;

    /// The named bounded property: the mirror equals the reference on
    /// the bounded domain (request bytes and limits both <= 255).
    /// Explicit assumption: the u8 domain (the 077-style length caps).
    #[cfg_attr(kani, kani::proof)]
    #[cfg_attr(kani, kani::width_limit(255))]
    fn mirror_matches_reference() {
        let request: Option<u8> = kani::any();
        let limit: u8 = kani::any();
        let reference = match request {
            Some(bytes) => bytes as u64 <= limit as u64,
            None => false,
        };
        assert_eq!(admitted(request.map(|b| b as u64), limit as u64), reference);
    }

    /// The weakened variant A PRODUCES a counterexample in the bounded
    /// domain. Explicit assumption: a nonzero limit is meaningful.
    #[cfg_attr(kani, kani::proof)]
    #[cfg_attr(kani, kani::width_limit(255))]
    fn weakened_absent_admits_without_evidence() {
        let limit: u8 = kani::any();
        kani::assume(limit >= 1);
        assert!(
            !weakened_absent_passes(None, limit as u64),
            "counterexample: the absent field auto-passed"
        );
    }
}
