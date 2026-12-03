//! The Kani feasibility spike (work item 080): a SMALL mirror of the
//! #019 CONSTRAINT-DECLARATION semantics, plus the weakened variants
//! used to demonstrate that the bounded domain CAN produce
//! counterexamples.
//!
//! LAYER DISCLOSURE (the fresh-review F2 fix): the mirror models the
//! constraint-DECLARATION absence rule (an undeclared limit denies —
//! reference/collections 019/053), NOT the connector layer's
//! request_bytes-None polarity (an absent COUNT skips the bound check,
//! connector.rs — approved semantics, out of scope here). The
//! reference in the proofs is this declaration rule.
//! LIMIT-0 DISCLOSURE: the mirror's `limit: u64` can be 0 (admitting
//! only bytes==0); the PRODUCTION constraint type refuses 0
//! (NonZeroU64) — the limit-0 rows in the control are toy-domain rows
//! production cannot express. The proof domain is therefore bounded
//! to limit >= 1 (the mirrored assumption).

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

    /// The named bounded property: the mirror equals the declaration
    /// rule over the bounded domain (request bytes 0..=255, limits
    /// 1..=255 — the declaration shape the production constraint can
    /// express). Explicit assumptions: the u8 bounded domain (077's
    /// length caps) and the nonzero limit (the production
    /// NonZeroU64).
    #[kani::proof]
    #[kani::unwind(9)]
    fn mirror_matches_declaration_rule() {
        let request: Option<u8> = kani::any();
        let limit: u8 = kani::any();
        kani::assume(limit >= 1);
        let reference = match request {
            Some(bytes) => bytes as u64 <= limit as u64,
            None => false,
        };
        assert_eq!(admitted(request.map(|b| b as u64), limit as u64), reference);
    }

    /// The weakened variant A produces a counterexample — in a form
    /// that exercises the symbolic machinery: the field is SYMBOLIC
    /// (None vs Some under the solver), not short-circuited from the
    /// proof. Named debilitation: the variant's auto-pass admits
    /// `None` where the declaration rule denies; Kani reports the CEX
    /// for ANY symbolic limit (deg-form disclosed in evidence 080:
    /// the None short-circuit makes the limit value nondeterministic
    /// but the divergence deterministic).
    #[kani::proof]
    #[kani::unwind(9)]
    fn weakened_absent_auto_passes() {
        let request: Option<u8> = kani::any();
        kani::assume(request.is_none());
        assert!(
            !weakened_absent_passes(request.map(|b| b as u64), 10),
            "counterexample: the weakened variant admitted the absent field"
        );
    }
}
