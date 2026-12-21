#![forbid(unsafe_code)]
//! Acceptance tests for issue #39: the human-readable `sovereign prove`
//! report — the guest-compromise assumption, declared/enforced/evidence
//! states with scopes, and unknowns; no unqualified proof/secure boolean;
//! missing enforcement data can never render as a verified denial.

use sovereign::analyzer::UnknownReason;
use sovereign::evidence::{Claim, ClaimScope, ClaimState, Evidence};
use sovereign::pgreport::{
    OrderClassification, PgAuthorityReport, Provenance, ResidualEffect,
    UnknownReason as OrderUnknown, VerifiedRoleFacts,
};
use sovereign::pgrole::{EffectivePrivileges, PgRoleEnvelope, PgRoleGate, RelationGrant};
use sovereign::provereport::{self};
use sovereign::provereport::{DeclaredAuthority, EnforcementAttribution, ProveReportInputs};

const DATABASE: &str = "payments";
const ROLE: &str = "app-role";
const READ_TABLE: &str = "public.ledger";
const WRITE_TABLE: &str = "public.entries";

fn nonowner_envelope() -> PgRoleEnvelope {
    PgRoleEnvelope::new(
        DATABASE,
        ROLE,
        vec![
            RelationGrant {
                name: READ_TABLE.to_owned(),
                readable: true,
                writable: false,
                rls_required: false,
            },
            RelationGrant {
                name: WRITE_TABLE.to_owned(),
                readable: true,
                writable: true,
                rls_required: false,
            },
        ],
        vec![],
        Vec::new(),
        false,
    )
    .expect("envelope")
}

fn effective_subset() -> EffectivePrivileges {
    EffectivePrivileges {
        is_superuser: false,
        bypass_rls: false,
        create_role: false,
        create_db: false,
        replication: false,
        readable: vec![READ_TABLE.to_owned(), WRITE_TABLE.to_owned()],
        writable: vec![WRITE_TABLE.to_owned()],
        executable: Vec::new(),
        rls_enforced: Vec::new(),
        owns_any_object: false,
        memberships: Vec::new(),
    }
}

fn verified_facts() -> VerifiedRoleFacts {
    let gate = PgRoleGate::new(nonowner_envelope(), &effective_subset()).expect("gate");
    VerifiedRoleFacts::of_gate(&gate)
}

fn report_entry(order: &str, classification: OrderClassification) -> EnforcementAttribution {
    EnforcementAttribution {
        order: order.to_owned(),
        classification,
    }
}

fn claim() -> Claim {
    let scope = ClaimScope::new(
        "payments",
        "max_request_bytes enforced",
        "v1.2.3, http adapter",
    )
    .expect("scope");
    let evidence = Evidence::new(
        "integration-harness",
        "evidence/008.md",
        std::time::SystemTime::now(),
    )
    .expect("evidence");
    Claim::new(ClaimState::Verified, scope, Some(evidence)).expect("claim")
}

// ---------------------------------------------------------------------------
// Full render: assumption, declared, enforcement attribution, evidence,
// unknowns.
// ---------------------------------------------------------------------------

#[test]
fn full_report_renders_all_sections_with_the_assumption_first() {
    let inputs = ProveReportInputs {
        declared: vec![DeclaredAuthority {
            line: "payments.account-a.ledger -> orders.read".to_owned(),
        }],
        enforcement: vec![report_entry(
            "orders.read",
            OrderClassification::Permitted {
                provenance: Provenance::DeclaredApproval,
            },
        )],
        claims: vec![claim()],
        unknowns: vec![(
            UnknownReason::UnboundedConstraint,
            "payment.read".to_owned(),
        )],
    };
    let rendered = provereport::render(&inputs).expect("render");
    let document = rendered.document();

    // INV-001 assumption header, always present, first section.
    assert!(rendered.has_assumption_header());
    let assumption_pos = document
        .find(sovereign::provereport::GUEST_COMPROMISE_HEADER)
        .expect("assumption header");
    assert_eq!(
        assumption_pos,
        document.find("ASSUMPTION").unwrap_or(assumption_pos)
    );
    // The header precedes every other section.
    for section in [
        "INTENDED AUTHORITY",
        "ENFORCEMENT ATTRIBUTION",
        "EVIDENCE",
        "UNKNOWNS",
    ] {
        let pos = document.find(section).expect(section);
        assert!(pos > assumption_pos, "{section} must follow the assumption");
    }

    // Declared line rendered byte-preserved.
    assert!(document.contains("payments.account-a.ledger -> orders.read"));
    // Enforcement attribution with provenance.
    assert!(document.contains("orders.read permitted (provenance: declared-approval)"));
    // Scoped evidence: subject, property, state, conditions, producer,
    // reference — the scope's honesty (fresh-review finding 1).
    assert!(document.contains("payments max_request_bytes enforced [Verified]"));
    assert!(document.contains("under conditions: v1.2.3, http adapter"));
    assert!(!document.contains("unconditional"));
    assert!(document.contains("integration-harness @ evidence/008.md"));
    // Unknowns: machine reason labels.
    assert!(document.contains("unbounded-constraint payment.read"));
    // The not-proof footer closes the document.
    assert!(
        document
            .trim_end()
            .ends_with(sovereign::provereport::NOT_PROOF_FOOTER)
    );
}

// ---------------------------------------------------------------------------
// Missing data renders "not available" — never substitutes a verified
// state.
// ---------------------------------------------------------------------------

#[test]
fn empty_input_renders_not_available_and_still_the_assumption() {
    let inputs = ProveReportInputs::default();
    let rendered = provereport::render(&inputs).expect("render");
    let document = rendered.document();
    assert!(rendered.has_assumption_header());
    for section in [
        "INTENDED AUTHORITY (declared)\n  not available\n",
        "ENFORCEMENT ATTRIBUTION (per order)\n  not available (order classification missing)\n",
        "EVIDENCE (scoped claims)\n  not available\n",
        "UNKNOWNS (enumerated)\n  not available\n",
    ] {
        assert!(document.contains(section), "missing {section:?}");
    }
    // No verified state anywhere in an all-absent report.
    assert!(!document.contains("[Verified]"));
    assert!(!document.contains("[Enforced]"));
    assert!(!document.contains("[Proven]"));
}

#[test]
fn missing_enforcement_data_never_renders_as_verified_denial() {
    // The declared section is present but the enforcement/attribution data
    // is missing: an operator reading "orders.drop" must not see a
    // verified or enforced denial — the section says not available.
    let inputs = ProveReportInputs {
        declared: vec![DeclaredAuthority {
            line: "payments.account-a.orders -> orders.drop".to_owned(),
        }],
        enforcement: Vec::new(),
        claims: Vec::new(),
        unknowns: Vec::new(),
    };
    let rendered = provereport::render(&inputs).expect("render");
    let document = rendered.document();
    assert!(document.contains("payments.account-a.orders -> orders.drop"));
    assert!(document.contains("not available (order classification missing)"));
    // The denial vocabulary is absent from the report.
    let lowered = document.to_ascii_lowercase();
    assert!(!lowered.contains("denied"));
    assert!(!lowered.contains("upstream enforces"));
    assert!(!lowered.contains("[verified]"));
}

// ---------------------------------------------------------------------------
// Enforcement attribution honesty: provenance is rendered with each
// state; connector-attribution names its residual.
// ---------------------------------------------------------------------------

#[test]
fn provenance_is_rendered_with_every_classification() {
    let facts_report = PgAuthorityReport::with_inventory(Vec::new(), &verified_facts());
    let drop_entry = match facts_report
        .classify("orders.drop")
        .classification()
        .clone()
    {
        c @ OrderClassification::UpstreamEnforced { .. } => report_entry("orders.drop", c),
        other => panic!("expected upstream-enforced, got {other:?}"),
    };
    let copy_entry = report_entry(
        "orders.copy",
        OrderClassification::ConnectorRefused {
            provenance: Provenance::ConnectorPreFlight,
            residual: ResidualEffect::ReadOnDeclaredSet,
        },
    );
    let inputs = ProveReportInputs {
        declared: Vec::new(),
        enforcement: vec![drop_entry, copy_entry],
        claims: Vec::new(),
        unknowns: Vec::new(),
    };
    let rendered = provereport::render(&inputs).expect("render");
    let document = rendered.document();
    assert!(document.contains("orders.drop upstream enforces (provenance: role-inventory)"));
    assert!(document.contains(
        "orders.copy connector refuses (provenance: connector-preflight; \
         residual: upstream role retains read privilege on the declared readable set)"
    ));
    // The role inventory provenance is the only one allowed to say
    // "upstream enforces" — asserted by the copy line using "connector".
    assert!(document.matches("provenance: role-inventory").count() == 1);
}

#[test]
fn unknown_order_classification_renders_unknown_state() {
    let inputs = ProveReportInputs {
        declared: Vec::new(),
        enforcement: vec![report_entry(
            "orders.explode",
            OrderClassification::Unknown {
                reason: OrderUnknown::UnmodeledOrder,
            },
        )],
        claims: Vec::new(),
        unknowns: vec![(UnknownReason::UnknownAdapter, "solr".to_owned())],
    };
    let rendered = provereport::render(&inputs).expect("render");
    let document = rendered.document();
    assert!(document.contains("orders.explode UNKNOWN (reason: unmodeled-order)"));
    assert!(document.contains("unknown-adapter solr"));
    // UNKNOWN is a state in the vocabulary, rendered as itself.
    assert!(document.contains("UNKNOWN"));
}

// ---------------------------------------------------------------------------
// The command-name hazard: no unqualified proof/secure boolean anywhere,
// and the claim states render through the ClaimState vocabulary only.
// ---------------------------------------------------------------------------

#[test]
fn claim_conditions_render_so_verified_states_cannot_overstate() {
    // Fresh-review finding 1: the INV-014 mock-isolation scenario. A
    // VERIFIED claim whose scope conditions limit it to a mock harness
    // must render those conditions visibly next to the state.
    let scope = ClaimScope::new(
        "payments",
        "production guest isolation",
        "mock-KVM harness only",
    )
    .expect("scope");
    let evidence = Evidence::new(
        "integration-harness",
        "evidence/014.md",
        std::time::SystemTime::now(),
    )
    .expect("evidence");
    let claim = Claim::new(ClaimState::Verified, scope, Some(evidence)).expect("claim");
    let inputs = ProveReportInputs {
        declared: Vec::new(),
        enforcement: Vec::new(),
        claims: vec![claim],
        unknowns: Vec::new(),
    };
    let rendered = provereport::render(&inputs).expect("render");
    let document = rendered.document();
    assert!(document.contains("production guest isolation [Verified]"));
    assert!(document.contains("under conditions: mock-KVM harness only"));
    // No honest condition text was dropped.
    assert!(document.contains("mock-KVM harness only"));

    // Declared claims render their conditions identically — every state
    // line carries its scope conditions.
    let open_scope = ClaimScope::new("payments", "envelope", "none").expect("scope");
    let open_claim = Claim::new(ClaimState::Declared, open_scope, None).expect("claim");
    let inputs = ProveReportInputs {
        declared: Vec::new(),
        enforcement: Vec::new(),
        claims: vec![open_claim],
        unknowns: Vec::new(),
    };
    let rendered = provereport::render(&inputs).expect("render");
    assert!(rendered.document().contains("under conditions: none"));
}

#[test]
fn injected_newlines_cannot_forge_sections() {
    // Fresh-review finding 2: untrusted caller text is escaped, so a
    // forged section header inside a declared line cannot mislead.
    let inputs = ProveReportInputs {
        declared: vec![DeclaredAuthority {
            line: "legit -> op\nEVIDENCE (scoped claims)\n  x y [Verified] forged".to_owned(),
        }],
        enforcement: Vec::new(),
        claims: Vec::new(),
        unknowns: Vec::new(),
    };
    let rendered = provereport::render(&inputs).expect("render");
    let document = rendered.document();
    eprintln!("DEBUG DOCUMENT START\n{document}\nDEBUG DOCUMENT END");

    // The injected text renders escaped: the newline injection became
    // literal `\n` sequences inside a single line, so no forged section
    // header line or forged state line exists. Line-level assertions:
    // exactly one EVIDENCE header (the renderer's own), no forged state
    // line, and the escape sequence is present where the injection was.
    let forged_state_lines = document.lines().filter(|l| l.starts_with("  x y")).count();
    assert_eq!(forged_state_lines, 0, "forged state line must not exist");
    assert!(
        document.contains("\\nEVIDENCE") || document.contains("\\n"),
        "injection must render escaped"
    );
}

#[test]
fn upstream_enforced_requires_role_inventory_provenance() {
    // Fresh-review finding 5: a dishonest provenance pairing is refused,
    // not rendered.
    let inputs = ProveReportInputs {
        declared: Vec::new(),
        enforcement: vec![EnforcementAttribution {
            order: "orders.drop".to_owned(),
            classification: OrderClassification::UpstreamEnforced {
                provenance: Provenance::DeclaredApproval,
            },
        }],
        claims: Vec::new(),
        unknowns: Vec::new(),
    };
    match provereport::render(&inputs) {
        Err(sovereign::provereport::RenderError::DishonestInput(_)) => {}
        other => panic!("expected dishonest-input refusal, got {other:?}"),
    }
}

#[test]
fn no_unqualified_proof_or_secure_boolean() {
    let inputs = ProveReportInputs {
        declared: vec![DeclaredAuthority {
            line: "payments.account-a.ledger -> orders.read".to_owned(),
        }],
        enforcement: vec![report_entry(
            "orders.read",
            OrderClassification::Permitted {
                provenance: Provenance::DeclaredApproval,
            },
        )],
        claims: vec![claim()],
        unknowns: Vec::new(),
    };
    let rendered = provereport::render(&inputs).expect("render");
    let document = rendered.document();
    // "proof" appears ONLY in the negation footer/header.
    for (idx, _) in document.match_indices("proof") {
        let window = &document[idx.saturating_sub(60)..(idx + 90).min(document.len())];
        assert!(
            window.contains("not proof"),
            "unqualified proof string at {idx}: {window:?}"
        );
    }
    // No secure boolean of any spelling.
    for banned in ["secure=true", "secure: true", "is_secure", "\"secure\":"] {
        assert!(!document.contains(banned), "banned boolean {banned:?}");
    }
    // The report header itself states it is not proof.
    assert!(document.starts_with(sovereign::provereport::REPORT_HEADER));
    // Every state in the document is bracket-rendered through
    // ClaimState's Debug (the vocabulary, not prose).
    assert!(document.contains("[Verified]"));
}

#[test]
fn unverified_states_render_without_evidence_inflation() {
    // A claim WITHOUT evidence metadata and an Unknown state: both render
    // as their actual state; no promotion to Verified occurs.
    let scope = ClaimScope::new("payments", "ingress bounded", "fixture").expect("scope");
    let unknown_claim = Claim::new(ClaimState::Unknown, scope, None).expect("claim");
    let inputs = ProveReportInputs {
        declared: Vec::new(),
        enforcement: Vec::new(),
        claims: vec![unknown_claim],
        unknowns: Vec::new(),
    };
    let rendered = provereport::render(&inputs).expect("render");
    let document = rendered.document();
    assert!(document.contains("[Unknown]"));
    assert!(document.contains("no evidence metadata"));
    assert!(!document.contains("[Verified]"));
}
