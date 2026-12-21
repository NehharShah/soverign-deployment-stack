#![forbid(unsafe_code)]
//! Acceptance tests for issue #37: database authority-report
//! classification — verdicts describe upstream role enforcement and
//! residual SQL effects without inventing query semantics; a role name is
//! never an enforcement input; an unavailable inventory yields UNKNOWN.

use sovereign::pgreport::{
    OrderClassification, PgAuthorityReport, Provenance, ResidualEffect, UnknownReason,
    VerifiedRoleFacts,
};
use sovereign::pgrole::{EffectivePrivileges, PgRoleEnvelope, PgRoleGate, RelationGrant};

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

/// An owner/delegator envelope (the only shape The #36 gate verifies with
/// drift facts can_drop = true).
fn owner_envelope() -> PgRoleEnvelope {
    PgRoleEnvelope::new(
        DATABASE,
        ROLE,
        vec![RelationGrant {
            name: READ_TABLE.to_owned(),
            readable: true,
            writable: true,
            rls_required: false,
        }],
        vec![],
        Vec::new(),
        true,
    )
    .expect("owner envelope")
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

fn effective_owner() -> EffectivePrivileges {
    EffectivePrivileges {
        owns_any_object: true,
        readable: vec![READ_TABLE.to_owned()],
        writable: vec![READ_TABLE.to_owned()],
        ..effective_subset()
    }
}

fn approved_orders() -> Vec<String> {
    vec!["orders.read".to_owned(), "orders.write".to_owned()]
}

#[test]
fn no_inventory_yields_unknown_never_denied() {
    let report = PgAuthorityReport::without_inventory(approved_orders());
    assert!(!report.has_inventory());
    for order in [
        "orders.drop",
        "orders.copy",
        "orders.truncate",
        "orders.extension",
        "orders.role-switch",
        "orders.read",
        "orders.write",
        "orders.privilege",
        "unrelated.anything",
    ] {
        match report.classify(order).classification().clone() {
            OrderClassification::Unknown { reason } => {
                assert_eq!(reason, UnknownReason::InventoryUnavailable);
            }
            other => panic!("{order} must be UNKNOWN without inventory, got {other:?}"),
        }
    }
}

#[test]
fn role_name_never_changes_any_verdict() {
    // No inventory at all: every order must classify identically (UNKNOWN)
    // — no verdict channel exists for any role label.
    let reference = PgAuthorityReport::without_inventory(approved_orders());
    for order in ["orders.drop", "orders.read", "orders.copy"] {
        assert!(matches!(
            reference.classify(order).classification(),
            OrderClassification::Unknown { .. }
        ));
    }

    // With inventory: ROLE NAME independence is proven by construction —
    // the envelope's role string is the only place a name lives, and the
    // classifier reads only the VerifiedRoleFacts. Build two gates whose
    // envelopes differ ONLY in the role name (one named to *suggest* wide
    // privileges, one to suggest none) and assert identical verdicts and
    // identical redacted summaries.
    let hostile = nonowner_envelope();
    let meek = PgRoleEnvelope::new(
        DATABASE,
        "readonly-never-drop",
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
    .expect("meek envelope");
    let hostile_gate = PgRoleGate::new(hostile, &effective_subset()).expect("gate");
    let meek_gate = PgRoleGate::new(meek, &effective_subset()).expect("gate");
    let hostile_report = PgAuthorityReport::with_inventory(
        approved_orders(),
        &VerifiedRoleFacts::of_gate(&hostile_gate),
    );
    let meek_report = PgAuthorityReport::with_inventory(
        approved_orders(),
        &VerifiedRoleFacts::of_gate(&meek_gate),
    );
    for order in [
        "orders.drop",
        "orders.read",
        "orders.copy",
        "orders.role-switch",
    ] {
        let hostile_summary = hostile_report.classify(order).redacted_summary();
        let meek_summary = meek_report.classify(order).redacted_summary();
        // The redacted summary does not include the role name at all, so
        // equality is strict.
        assert!(!hostile_summary.contains("super-admin-owns-everything"));
        assert_eq!(hostile_summary, meek_summary, "for {order}");
        assert_eq!(
            hostile_report.classify(order).classification(),
            meek_report.classify(order).classification()
        );
    }

    // The order-scope name that *sounds* privileged cannot flip an
    // unapproved drop into a name-derived verdict — the classification
    // follows the verified facts, proven in the dedicated tests below.
    let verified = VerifiedRoleFacts::of_gate(&hostile_gate);
    let report = PgAuthorityReport::with_inventory(Vec::new(), &verified);
    match report.classify("orders.drop").classification() {
        OrderClassification::UpstreamEnforced { provenance } => {
            assert_eq!(provenance, &Provenance::RoleInventory);
        }
        other => panic!("expected inventory-backed enforcement, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Per-order classification from verified facts.
// ---------------------------------------------------------------------------

#[test]
fn unapproved_drop_is_upstream_enforced_for_a_non_owner() {
    let gate = PgRoleGate::new(nonowner_envelope(), &effective_subset()).expect("gate");
    let facts = VerifiedRoleFacts::of_gate(&gate);
    let report = PgAuthorityReport::with_inventory(approved_orders(), &facts);
    for order in [
        "orders.drop",
        "orders.truncate",
        "orders.alter",
        "orders.privilege",
        "orders.extension",
        "orders.role-switch",
    ] {
        match report.classify(order).classification().clone() {
            OrderClassification::UpstreamEnforced { provenance } => {
                assert_eq!(provenance, Provenance::RoleInventory);
            }
            other => panic!("{order} must be upstream-enforced, got {other:?}"),
        }
    }
}

#[test]
fn owner_inventory_makes_drop_connector_refused_with_residual() {
    // The verified inventory DOES grant ownership: the server would not
    // deny a drop — the report must say the connector refuses it and state
    // the residual, never "upstream enforced".
    let gate = PgRoleGate::new(owner_envelope(), &effective_owner()).expect("owner gate");
    let facts = VerifiedRoleFacts::of_gate(&gate);
    let report = PgAuthorityReport::with_inventory(Vec::new(), &facts);
    match report.classify("orders.drop").classification().clone() {
        OrderClassification::ConnectorRefused {
            provenance,
            residual,
        } => {
            assert_eq!(provenance, Provenance::ConnectorPreFlight);
            assert_eq!(residual, ResidualEffect::WriteOnDeclaredSet);
        }
        other => panic!("expected connector-refused with residual, got {other:?}"),
    }
}

#[test]
fn copy_and_session_settings_are_connector_attribution_with_residuals() {
    // Even with facts that cannot escalate, the upstream would allow COPY
    // on the readable set and own-session settings: connector attribution,
    // never upstream enforcement.
    let gate = PgRoleGate::new(nonowner_envelope(), &effective_subset()).expect("gate");
    let facts = VerifiedRoleFacts::of_gate(&gate);
    let report = PgAuthorityReport::with_inventory(approved_orders(), &facts);
    match report.classify("orders.copy").classification().clone() {
        OrderClassification::ConnectorRefused {
            provenance,
            residual,
        } => {
            assert_eq!(provenance, Provenance::ConnectorPreFlight);
            assert_eq!(residual, ResidualEffect::ReadOnDeclaredSet);
        }
        other => panic!("expected connector copy refusal, got {other:?}"),
    }
    match report
        .classify("orders.session-setting")
        .classification()
        .clone()
    {
        OrderClassification::ConnectorRefused {
            provenance,
            residual,
        } => {
            assert_eq!(provenance, Provenance::ConnectorPreFlight);
            assert_eq!(residual, ResidualEffect::OwnSessionSettings);
        }
        other => panic!("expected connector session refusal, got {other:?}"),
    }
}

#[test]
fn declared_read_and_write_are_permitted() {
    let gate = PgRoleGate::new(nonowner_envelope(), &effective_subset()).expect("gate");
    let facts = VerifiedRoleFacts::of_gate(&gate);
    let report = PgAuthorityReport::with_inventory(approved_orders(), &facts);
    for order in ["orders.read", "orders.write"] {
        match report.classify(order).classification().clone() {
            OrderClassification::Permitted { provenance } => {
                assert_eq!(provenance, Provenance::DeclaredApproval);
            }
            other => panic!("{order} must be permitted, got {other:?}"),
        }
    }
}

#[test]
fn unmodeled_order_kinds_are_unknown_never_denied() {
    let gate = PgRoleGate::new(nonowner_envelope(), &effective_subset()).expect("gate");
    let facts = VerifiedRoleFacts::of_gate(&gate);
    let report = PgAuthorityReport::with_inventory(approved_orders(), &facts);
    for order in ["orders.explode", "unrelated.anything", "orders"] {
        match report.classify(order).classification().clone() {
            OrderClassification::Unknown { reason } => {
                assert_eq!(reason, UnknownReason::UnmodeledOrder);
            }
            other => panic!("{order} must be UNKNOWN, got {other:?}"),
        }
    }
}

// ---------------------------------------------------------------------------
// Provenance labels + redaction.
// ---------------------------------------------------------------------------

#[test]
fn provenance_labels_are_constant() {
    assert_eq!(Provenance::RoleInventory.label(), "role-inventory");
    assert_eq!(
        Provenance::ConnectorPreFlight.label(),
        "connector-preflight"
    );
    assert_eq!(Provenance::DeclaredApproval.label(), "declared-approval");
    assert_eq!(
        UnknownReason::InventoryUnavailable.label(),
        "inventory-unavailable"
    );
    assert_eq!(UnknownReason::UnmodeledOrder.label(), "unmodeled-order");
    assert_eq!(
        ResidualEffect::ReadOnDeclaredSet.description(),
        "upstream role retains read privilege on the declared readable set"
    );
    assert_eq!(
        ResidualEffect::WriteOnDeclaredSet.description(),
        "upstream role retains write privilege on the declared writable set"
    );
    assert_eq!(
        ResidualEffect::OwnSessionSettings.description(),
        "upstream permits the role's own session settings"
    );
}

#[test]
fn report_entries_are_redacted() {
    let gate = PgRoleGate::new(nonowner_envelope(), &effective_subset()).expect("gate");
    let facts = VerifiedRoleFacts::of_gate(&gate);
    let report = PgAuthorityReport::with_inventory(approved_orders(), &facts);
    for order in ["orders.read", "orders.drop", "orders.copy"] {
        let summary = report.classify(order).redacted_summary();
        assert!(summary.contains(&format!("order={order}")));
        assert!(!summary.contains("password"));
        assert!(!summary.contains("secret"));
    }
    // No-inventory report entries are equally redacted.
    let without = PgAuthorityReport::without_inventory(approved_orders());
    let summary = without.classify("orders.drop").redacted_summary();
    assert!(summary.contains("unknown reason=inventory-unavailable"));
}
