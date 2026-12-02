#![forbid(unsafe_code)]
//! Acceptance tests for issue #41: declared-versus-enforced comparison —
//! a network-only adapter cannot stand in for a method+path capability
//! (downgrade detected with a concrete wider-authority witness), semantic
//! claims match byte-exactly, incomparable relationships return UNKNOWN,
//! and malformed declarations refuse.

use sovereign::enforce::{
    Comparison, DeclaredAuthority, Enforcement, NetworkWitness, UnknownReason, compare,
};

fn declared() -> DeclaredAuthority {
    DeclaredAuthority::new("POST", "/v1/payment_intents").expect("declared")
}

// ---------------------------------------------------------------------------
// Semantic cover: byte-exact match agrees; byte differences are UNKNOWN.
// ---------------------------------------------------------------------------

#[test]
fn exact_semantic_claim_agrees() {
    let enforcement = Enforcement::Semantic {
        method: "POST",
        path: "/v1/payment_intents".to_owned(),
    };
    assert!(matches!(
        compare(&declared(), &enforcement),
        Ok(Comparison::Equal)
    ));
    // Same shape on a second capability.
    let declared_get = DeclaredAuthority::new("GET", "/v1/payment_intents").expect("declared");
    let get_claim = Enforcement::Semantic {
        method: "GET",
        path: "/v1/payment_intents".to_owned(),
    };
    assert!(matches!(
        compare(&declared_get, &get_claim),
        Ok(Comparison::Equal)
    ));
    let _ = NetworkWitness {
        host: "h".to_owned(),
        all_methods: true,
        all_paths: true,
        payload_bound_absent: true,
    };
}

#[test]
fn semantic_mismatches_return_unknown_never_equal_or_downgrade() {
    let declared = declared();
    for enforcement in [
        // Different method: incomparable (the adapter could be stricter
        // OR looser — the comparison refuses to guess the direction).
        Enforcement::Semantic {
            method: "GET",
            path: "/v1/payment_intents".to_owned(),
        },
        // Different path: same-byte-difference discipline.
        Enforcement::Semantic {
            method: "POST",
            path: "/v1/payment_intents/extra".to_owned(),
        },
        // Case-folded method is a different method byte-for-byte.
        Enforcement::Semantic {
            method: "PATCH",
            path: "/v1/payment_intents".to_owned(),
        },
    ] {
        match compare(&declared, &enforcement).expect("valid inputs") {
            Comparison::Unknown { reason } => {
                assert_eq!(reason, UnknownReason::SemanticMismatch);
            }
            other => panic!("expected UNKNOWN for {enforcement:?}, got {other:?}"),
        }
    }
}

#[test]
fn byte_folding_of_paths_cannot_pass() {
    let declared = DeclaredAuthority::new("POST", "/v1/payment_intents").expect("declared");
    // Case-folded and prefix/substring path spellings must not equal.
    for path in [
        "/V1/PAYMENT_INTENTS",
        "/v1/payment_intents/",
        "/v1/payment_intent",
        "/v1/payments_intents",
    ] {
        let enforcement = Enforcement::Semantic {
            method: "POST",
            path: path.to_owned(),
        };
        match compare(&declared, &enforcement).expect("valid inputs") {
            Comparison::Unknown { reason } => {
                assert_eq!(reason, UnknownReason::SemanticMismatch);
            }
            Comparison::Equal => panic!("path {path:?} must not be equal"),
            other => panic!("unexpected {other:?}"),
        }
    }
}

// ---------------------------------------------------------------------------
// The target: a network-only adapter trying to stand in for a semantic
// capability downgrades — with a concrete witness.
// ---------------------------------------------------------------------------

#[test]
fn network_only_for_delete_capability_downgrades_with_witness() {
    // A network-only adapter cannot supply a method+path capability: the
    // comparison detects the downgrade regardless of the pipeline details.
    let declared = declared();
    let enforcement = Enforcement::NetworkOnly {
        host: "api.stripe.com".to_owned(),
    };
    match compare(&declared, &enforcement).expect("valid inputs") {
        Comparison::Downgraded { witness } => {
            assert_eq!(witness.host, "api.stripe.com");
            assert!(witness.all_methods && witness.all_paths && witness.payload_bound_absent);
            assert_eq!(
                witness.description(),
                "all methods, all paths on the host, and no declared payload bound"
            );
        }
        other => panic!("expected downgrade, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Unknown adapters: incomparable is UNKNOWN.
// ---------------------------------------------------------------------------

#[test]
fn unknown_adapters_return_unknown() {
    let declared = declared();
    let unknown = Enforcement::Unknown {
        reason: "unregistered adapter",
    };
    match compare(&declared, &unknown).expect("valid inputs") {
        Comparison::Unknown { reason } => {
            assert_eq!(reason, UnknownReason::UnmodeledAdapter);
        }
        other => panic!("expected UNKNOWN, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Malformed declarations refuse — never default to Equal.
// ---------------------------------------------------------------------------

#[test]
fn malformed_declared_refuses() {
    for error in [
        DeclaredAuthority::new("FETCH", "/x"),
        DeclaredAuthority::new("POST", ""),
        DeclaredAuthority::new("POST", "no-leading-slash"),
        DeclaredAuthority::new("POST", "/x".repeat(600)),
        DeclaredAuthority::new("POST", "/x%41"),
        DeclaredAuthority::new("POST", "/x y"),
        // The #26 grammar the comparison cites: segment-structure shapes.
        DeclaredAuthority::new("POST", "/v1//x"),
        DeclaredAuthority::new("POST", "/v1/x/"),
        DeclaredAuthority::new("POST", "/v1/./x"),
        DeclaredAuthority::new("POST", "/v1/../sniff"),
    ] {
        let error = error.expect_err("declared shape must refuse");
        assert_eq!(error.denial_class(), "InvalidDecl", "for {error}");
    }
}

#[test]
fn invalid_enforcement_claims_refuse() {
    // Fresh-review finding F3: enforcement claims are validated — a
    // malformed claim is an invalid claim, never an Equal or a silent
    // Downgrade.
    let declared = declared();
    for enforcement in [
        Enforcement::Semantic {
            method: "EXPLOIT",
            path: "/v1/payment_intents".to_owned(),
        },
        Enforcement::Semantic {
            method: "POST",
            path: "no-leading-slash".to_owned(),
        },
        Enforcement::Semantic {
            method: "POST",
            path: "".to_owned(),
        },
        Enforcement::NetworkOnly {
            host: String::new(),
        },
    ] {
        let error =
            compare(&declared, &enforcement).expect_err("enforcement claim must be refused");
        assert_eq!(
            error.denial_class(),
            "InvalidEnforcement",
            "for {enforcement:?}"
        );
    }
}

#[test]
fn empty_host_claim_refuses() {
    let declared = declared();
    let enforcement = Enforcement::NetworkOnly {
        host: "".to_owned(),
    };
    let error = compare(&declared, &enforcement).expect_err("empty host must be refused");
    assert_eq!(error.denial_class(), "InvalidEnforcement");
}

#[test]
fn downgrade_summary_is_constant() {
    let witness = NetworkWitness {
        host: "any".to_owned(),
        all_methods: true,
        all_paths: true,
        payload_bound_absent: true,
    };
    assert_eq!(
        sovereign::enforce::downgrade_summary(&witness),
        "network-only adapter supplies strictly wider authority than the declared capability"
    );
}
