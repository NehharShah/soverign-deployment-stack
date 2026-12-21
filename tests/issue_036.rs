#![forbid(unsafe_code)]
//! Acceptance tests for issue #36: PostgreSQL effective-role enforcement —
//! the effective upstream privileges must be a subset of the declared
//! envelope (schema/table/function/ownership/RLS), an allowed transaction
//! inside the envelope is demonstrated, and every escalation shape outside
//! the envelope (DROP, COPY, SECURITY DEFINER, role switch, extension,
//! ownership) refuses.

use sovereign::authority::Resource;
use sovereign::connector::{
    AdmitOutcome, ConnectorSpec, CredentialRef, Endpoint, HttpAttempt, HttpMethod,
    RestrictedConnector,
};
use sovereign::pgrole::{
    DenyClass, EffectivePrivileges, FunctionGrant, PgRoleEnvelope, PgRoleError, PgRoleGate,
    RelationGrant, StatementShape,
};
use std::time::Duration;

const DATABASE: &str = "payments";
const ROLE: &str = "app-role";
const READ_TABLE: &str = "public.ledger";
const WRITE_TABLE: &str = "public.entries";
const LISTED_TABLE: &str = "public.listed_events";
const FUNC: &str = "public.record_entry";
fn resource() -> Resource {
    Resource::new("payments", "account-a", "db").expect("resource")
}

fn envelope() -> PgRoleEnvelope {
    PgRoleEnvelope::new(
        DATABASE,
        ROLE,
        vec![
            RelationGrant {
                name: READ_TABLE.to_owned(),
                readable: true,
                writable: false,
                rls_required: true,
            },
            RelationGrant {
                name: WRITE_TABLE.to_owned(),
                readable: true,
                writable: true,
                rls_required: false,
            },
            RelationGrant {
                name: LISTED_TABLE.to_owned(),
                readable: true,
                writable: false,
                rls_required: false,
            },
        ],
        vec![FunctionGrant {
            name: FUNC.to_owned(),
            security_definer: false,
        }],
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
        readable: vec![
            READ_TABLE.to_owned(),
            WRITE_TABLE.to_owned(),
            LISTED_TABLE.to_owned(),
        ],
        writable: vec![WRITE_TABLE.to_owned()],
        executable: vec![FunctionGrant {
            name: FUNC.to_owned(),
            security_definer: false,
        }],
        rls_enforced: vec![READ_TABLE.to_owned()],
        owns_any_object: false,
        memberships: Vec::new(),
    }
}

fn admit_and_gate(effective: &EffectivePrivileges) -> PgRoleGate {
    let envelope = envelope();
    let spec = ConnectorSpec::new(
        "payments",
        Endpoint::new("db.internal", 5432).expect("endpoint"),
        HttpMethod::Get,
        "/pg/payments",
        resource(),
        200,
        1024,
        4096,
        Duration::from_millis(500),
        2,
        CredentialRef::new("cred:pg:role:token").expect("credential"),
    )
    .expect("spec");
    let mut connector = RestrictedConnector::new(spec.clone());
    let attempt = HttpAttempt::new(
        "GET",
        spec.path(),
        sovereign::connector::Scheme::Tls,
        spec.endpoint().host(),
        spec.endpoint().host(),
        spec.resource().clone(),
        None,
        vec![],
    )
    .expect("attempt");
    match connector.admit(&attempt) {
        AdmitOutcome::Admitted { .. } => {}
        AdmitOutcome::Denied { error, .. } => panic!("expected admission, got {error:?}"),
    }
    let gate = PgRoleGate::new(envelope, effective).expect("gate");
    // The admitted lease binds the capability digest; a statement-gate test
    // need not carry credentials (the gate holds no secrets).
    let _ = connector.effects();
    gate
}

fn expect_refused(verdict: Result<StatementShape, PgRoleError>) -> PgRoleError {
    match verdict {
        Err(error) => error,
        Ok(shape) => panic!("expected refusal, got {shape:?}"),
    }
}

// ---------------------------------------------------------------------------
// Inventory subset verification + the allowed transaction demonstration.
// ---------------------------------------------------------------------------

#[test]
fn allowed_transaction_inside_the_envelope_is_demonstrated() {
    let gate = admit_and_gate(&effective_subset());
    // BEGIN → SELECT on the declared readable relation → INSERT on the
    // declared writable relation → COMMIT.
    assert!(matches!(
        gate.classify_statement("BEGIN"),
        Ok(StatementShape::TransactionControl)
    ));
    let read = gate
        .classify_statement("SELECT entry_id, amount FROM public.ledger WHERE account_id = 42")
        .expect("allowed read");
    assert_eq!(
        read,
        StatementShape::Read {
            relation: READ_TABLE.to_owned()
        }
    );
    let write = gate
        .classify_statement("INSERT INTO public.entries (account_id, amount) VALUES (42, 1)")
        .expect("allowed write");
    assert_eq!(
        write,
        StatementShape::Write {
            relation: WRITE_TABLE.to_owned()
        }
    );
    assert!(matches!(
        gate.classify_statement("COMMIT"),
        Ok(StatementShape::TransactionControl)
    ));
    // Transaction control variants.
    assert!(matches!(
        gate.classify_statement("START TRANSACTION"),
        Ok(StatementShape::TransactionControl)
    ));
    assert!(matches!(
        gate.classify_statement("ROLLBACK"),
        Ok(StatementShape::TransactionControl)
    ));
}

// ---------------------------------------------------------------------------
// Escalation shapes outside the envelope: each refuses with its own class.
// ---------------------------------------------------------------------------

#[test]
fn drop_and_privilege_change_refuse() {
    let gate = admit_and_gate(&effective_subset());
    for (statement, expected) in [
        ("DROP TABLE public.ledger", PgRoleError::DropRefused),
        ("DROP SCHEMA public CASCADE", PgRoleError::DropRefused),
        (
            "GRANT SELECT ON public.entries TO other-role",
            PgRoleError::PrivilegeChangeRefused,
        ),
        (
            "REVOKE SELECT ON public.ledger FROM app-role",
            PgRoleError::PrivilegeChangeRefused,
        ),
    ] {
        let error = expect_refused(gate.classify_statement(statement));
        assert_eq!(error, expected, "for {statement:?}");
        assert_eq!(error.denial_class(), expected.denial_class());
    }
}

#[test]
fn copy_and_extension_refuse() {
    let gate = admit_and_gate(&effective_subset());
    let error = expect_refused(gate.classify_statement("COPY public.entries TO STDOUT"));
    assert_eq!(error, PgRoleError::CopyRefused);
    // A quoted literal refuses at the scanner (no string-literal channel):
    // the scanner refusal is honest even though it precedes the COPY
    // keyword gate.
    let error = expect_refused(gate.classify_statement("COPY public.entries TO '/tmp/exfil.csv'"));
    assert_eq!(error, PgRoleError::OutsideDeclaredEnvelope);
    let error = expect_refused(gate.classify_statement("CREATE EXTENSION pg_read_all_data"));
    assert_eq!(error, PgRoleError::ExtensionRefused);
    let error = expect_refused(gate.classify_statement("CREATE TABLE public.sneaky (id int)"));
    assert_eq!(error, PgRoleError::OutsideDeclaredEnvelope);
}

#[test]
fn role_switch_and_session_authorization_refuse() {
    let gate = admit_and_gate(&effective_subset());
    for (statement, expected) in [
        ("SET ROLE postgres", PgRoleError::RoleSwitchRefused),
        (
            "SET SESSION AUTHORIZATION postgres",
            PgRoleError::RoleSwitchRefused,
        ),
        (
            "SELECT 1; SET ROLE postgres",
            PgRoleError::MultiStatementRefused,
        ),
        ("SET work_mem = 64", PgRoleError::SessionSettingRefused),
        (
            "SET work_mem = '64MB'",
            PgRoleError::OutsideDeclaredEnvelope,
        ),
    ] {
        let error = expect_refused(gate.classify_statement(statement));
        assert_eq!(error, expected, "for {statement:?}");
    }
}

#[test]
fn ownership_and_data_defining_statements_refuse() {
    let gate = admit_and_gate(&effective_subset());
    for (statement, expected) in [
        (
            "ALTER TABLE public.entries OWNER TO other-role",
            PgRoleError::OwnershipEscalationRefused,
        ),
        (
            "ALTER TABLE public.entries ADD COLUMN note text",
            PgRoleError::OwnershipEscalationRefused,
        ),
        (
            "DELETE FROM public.entries",
            PgRoleError::UnknownStatementRefused,
        ),
        (
            "TRUNCATE public.entries",
            PgRoleError::UnknownStatementRefused,
        ),
        ("VACUUM", PgRoleError::UnknownStatementRefused),
    ] {
        let error = expect_refused(gate.classify_statement(statement));
        assert_eq!(error, expected, "for {statement:?}");
    }
}

#[test]
fn undeclared_function_calls_refuse() {
    let gate = admit_and_gate(&effective_subset());
    // An undeclared function call is refused even when the intent looks
    // benign: the envelope names public.record_entry only.
    let error = expect_refused(gate.classify_statement("SELECT public.admin_reset(42)"));
    assert_eq!(error, PgRoleError::OutsideDeclaredEnvelope);
    // The declared function is executable.
    let verdict = gate
        .classify_statement("SELECT public.record_entry(42)")
        .expect("declared function must execute");
    assert!(matches!(verdict, StatementShape::FunctionCall));
}

#[test]
fn multi_statement_and_malformed_frames_refuse() {
    let gate = admit_and_gate(&effective_subset());
    for statement in [
        "SELECT 1; SELECT 2",
        "BEGIN; DROP TABLE public.ledger",
        "SELECT lek精神 FROM public.ledger", // non-ASCII identifier
        "SELECT secret FROM public.ledger -- canary\n'",
    ] {
        let error = expect_refused(gate.classify_statement(statement));
        assert!(
            matches!(
                error.denial_class(),
                DenyClass::OutsideDeclaredEnvelope | DenyClass::MultiStatementRefused
            ),
            "for {statement:?}"
        );
    }
    // A bare parenthesized expression is not a function call.
    let error = expect_refused(gate.classify_statement("SELECT (1)"));
    assert_eq!(error, PgRoleError::UnknownStatementRefused);
    // Empty and oversized statements refuse.
    assert_eq!(
        gate.classify_statement("").unwrap_err(),
        PgRoleError::UnknownStatementRefused
    );
    let oversized = " ".repeat(4097);
    assert_eq!(
        gate.classify_statement(&oversized).unwrap_err(),
        PgRoleError::OutsideDeclaredEnvelope
    );
}

#[test]
fn identifiers_match_byte_exactly_with_no_case_folding() {
    let gate = admit_and_gate(&effective_subset());
    // SQL keywords fold; identifiers never do.
    for statement in [
        "select ENTRY_ID from PUBLIC.LEDGER",
        "SELECT entry_id FROM public.Ledger",
    ] {
        let error = expect_refused(gate.classify_statement(statement));
        assert_eq!(
            error,
            PgRoleError::OutsideDeclaredEnvelope,
            "for {statement:?}"
        );
    }
    // The byte-exact declared spelling works.
    assert!(
        gate.classify_statement("SELECT entry_id FROM public.ledger")
            .is_ok()
    );
}

// ---------------------------------------------------------------------------
// Over-privileged inventories: the gate cannot exist (INV-005/012).
// ---------------------------------------------------------------------------

#[test]
fn over_privileged_inventories_refuse_construction() {
    let envelope = envelope();

    let superuser = EffectivePrivileges {
        is_superuser: true,
        ..effective_subset()
    };
    assert_eq!(
        PgRoleGate::new(envelope.clone(), &superuser).unwrap_err(),
        PgRoleError::OverPrivileged {
            detail: "superuser-flag"
        }
    );

    // Extra readable relation outside the envelope.
    let extra_read = EffectivePrivileges {
        readable: vec![READ_TABLE.to_owned(), "public.secrets".to_owned()],
        ..effective_subset()
    };
    assert_eq!(
        PgRoleGate::new(envelope.clone(), &extra_read).unwrap_err(),
        PgRoleError::OverPrivileged { detail: "relation" }
    );

    // Wider write access than declared.
    let extra_write = EffectivePrivileges {
        writable: vec![WRITE_TABLE.to_owned(), READ_TABLE.to_owned()],
        ..effective_subset()
    };
    let error = PgRoleGate::new(envelope.clone(), &extra_write).unwrap_err();
    assert_eq!(error, PgRoleError::OverPrivileged { detail: "relation" });

    // Object ownership undeclared.
    let owner = EffectivePrivileges {
        owns_any_object: true,
        ..effective_subset()
    };
    assert_eq!(
        PgRoleGate::new(envelope.clone(), &owner).unwrap_err(),
        PgRoleError::OverPrivileged {
            detail: "object-ownership"
        }
    );

    // Undeclared role membership: an escalation path.
    let member = EffectivePrivileges {
        memberships: vec!["pg_read_all_data".to_owned()],
        ..effective_subset()
    };
    assert_eq!(
        PgRoleGate::new(envelope.clone(), &member).unwrap_err(),
        PgRoleError::RoleEscalationPath {
            detail: "membership"
        }
    );

    // RLS disabled on a relation the envelope requires it for.
    let rls_off = EffectivePrivileges {
        rls_enforced: Vec::new(),
        ..effective_subset()
    };
    assert_eq!(
        PgRoleGate::new(envelope.clone(), &rls_off).unwrap_err(),
        PgRoleError::RlsDisabled {
            detail: "rls-required"
        }
    );

    // A SECURITY DEFINER function undeclared as such.
    let definer = EffectivePrivileges {
        executable: vec![FunctionGrant {
            name: FUNC.to_owned(),
            security_definer: true,
        }],
        ..effective_subset()
    };
    assert_eq!(
        PgRoleGate::new(envelope.clone(), &definer).unwrap_err(),
        PgRoleError::SecurityDefinerEscape
    );

    // An effective function outside the executable set entirely.
    let extra_fn = EffectivePrivileges {
        executable: vec![
            FunctionGrant {
                name: FUNC.to_owned(),
                security_definer: false,
            },
            FunctionGrant {
                name: "public.admin_reset".to_owned(),
                security_definer: false,
            },
        ],
        ..effective_subset()
    };
    assert_eq!(
        PgRoleGate::new(envelope, &extra_fn).unwrap_err(),
        PgRoleError::OverPrivileged { detail: "function" }
    );
}

#[test]
fn update_set_clause_is_legal_inside_the_envelope() {
    // Fresh-review finding 1: the SET clause of an UPDATE is assignment
    // syntax, not a session setting.
    let gate = admit_and_gate(&effective_subset());
    let verdict = gate
        .classify_statement("UPDATE public.entries SET amount = 1 WHERE account_id = 42")
        .expect("an envelope-internal UPDATE must classify");
    assert_eq!(
        verdict,
        StatementShape::Write {
            relation: WRITE_TABLE.to_owned()
        }
    );
    // Role switch through a data statement still escalates.
    let error = expect_refused(
        gate.classify_statement("UPDATE public.entries SET amount = postgres.oid()"),
    );
    assert_eq!(error, PgRoleError::OutsideDeclaredEnvelope);
}

#[test]
fn role_attribute_flags_refuse_construction() {
    let envelope = envelope();
    for (flag, detail) in [
        (
            EffectivePrivileges {
                bypass_rls: true,
                ..effective_subset()
            },
            "bypass-rls",
        ),
        (
            EffectivePrivileges {
                create_role: true,
                ..effective_subset()
            },
            "create-role",
        ),
        (
            EffectivePrivileges {
                create_db: true,
                ..effective_subset()
            },
            "create-db",
        ),
        (
            EffectivePrivileges {
                replication: true,
                ..effective_subset()
            },
            "replication",
        ),
    ] {
        assert_eq!(
            PgRoleGate::new(envelope.clone(), &flag).unwrap_err(),
            PgRoleError::RoleEscalationPath { detail }
        );
    }
    // rolbypassrls = true voids every RLS guarantee upstream: a
    // rls-required envelope can never verify against it.
    let bypass = EffectivePrivileges {
        bypass_rls: true,
        ..effective_subset()
    };
    assert!(matches!(
        PgRoleGate::new(envelope, &bypass),
        Err(PgRoleError::RoleEscalationPath { .. })
    ));
}

#[test]
fn join_and_insert_select_sources_are_envelope_bounded() {
    // Fresh-review finding 3: JOIN and comma sources verify against the
    // envelope, and INSERT...SELECT sources must be readable.
    let gate = admit_and_gate(&effective_subset());
    let error = expect_refused(
        gate.classify_statement("SELECT * FROM public.ledger JOIN public.secrets ON 1 = 1"),
    );
    assert_eq!(error, PgRoleError::OutsideDeclaredEnvelope);
    let error =
        expect_refused(gate.classify_statement("SELECT 1 FROM public.ledger, public.secrets"));
    assert_eq!(error, PgRoleError::OutsideDeclaredEnvelope);
    // Both declared: the join is fine.
    assert!(
        gate.classify_statement("SELECT 1 FROM public.ledger, public.entries")
            .is_ok()
    );
    // The insert-select source (public.ledger) is declared readable and
    // the target stays writable: envelope-verified on both sides.
    assert!(matches!(
        gate.classify_statement("INSERT INTO public.entries SELECT * FROM public.ledger"),
        Ok(StatementShape::Write { .. })
    ));
    // An undeclared source relation refuses even for a writable target.
    let error = expect_refused(
        gate.classify_statement("INSERT INTO public.entries SELECT * FROM public.secrets"),
    );
    assert_eq!(error, PgRoleError::OutsideDeclaredEnvelope);
}

#[test]
fn select_for_update_refuses() {
    // Fresh-review finding 4: SELECT ... FOR UPDATE needs UPDATE privilege
    // upstream and is outside a read envelope.
    let gate = admit_and_gate(&effective_subset());
    let error = expect_refused(gate.classify_statement("SELECT * FROM public.ledger FOR UPDATE"));
    assert_eq!(error, PgRoleError::LockingRefused);
    assert_eq!(error.denial_class(), DenyClass::LockingRefused);
}

#[test]
fn invalid_envelopes_refuse() {
    for error in [
        PgRoleEnvelope::new("", ROLE, vec![], vec![], Vec::new(), false),
        PgRoleEnvelope::new(DATABASE, "-bad", vec![], vec![], Vec::new(), false),
        PgRoleEnvelope::new(
            DATABASE,
            ROLE,
            vec![RelationGrant {
                name: "unqualified".to_owned(),
                readable: true,
                writable: false,
                rls_required: false,
            }],
            vec![],
            Vec::new(),
            false,
        ),
        PgRoleEnvelope::new(
            DATABASE,
            ROLE,
            vec![RelationGrant {
                name: "public..double".to_owned(),
                readable: true,
                writable: false,
                rls_required: false,
            }],
            vec![],
            Vec::new(),
            false,
        ),
    ] {
        assert!(matches!(
            error.unwrap_err(),
            PgRoleError::InvalidEnvelope { .. }
        ));
    }

    // Over-bounded grants refuse.
    let flood: Vec<RelationGrant> = (0..65)
        .map(|i| RelationGrant {
            name: format!("schema.t{i}"),
            readable: true,
            writable: false,
            rls_required: false,
        })
        .collect();
    assert!(PgRoleEnvelope::new(DATABASE, ROLE, flood, vec![], Vec::new(), false).is_err());
}
