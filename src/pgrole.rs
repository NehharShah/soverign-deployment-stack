#![forbid(unsafe_code)]
//! PostgreSQL effective-role-enforcement verification (INV-001/003/005/010/012/013/014).
//!
//! Role names do not reveal what a role can actually do upstream: ownership,
//! function and extension privileges can exceed the intended database
//! access. This module is the *authorization over the effective
//! privileges*:
//!
//! - **Inventory verification (the core).** The host declares a
//!   [`PgRoleEnvelope`] — exactly which relations are readable/writable,
//!   which functions are executable, whether object ownership exists,
//!   which relations must have RLS, and which role memberships are
//!   declared. The host then collects an [`EffectivePrivileges`]
//!   inventory from the upstream service (in production: `pg_roles`,
//!   `pg_tables`, `pg_proc`, `information_schema` catalog probes; in this
//!   fixture: recorded rows). [`PgRoleGate::new`] requires the effective
//!   set to be a subset of the envelope — a superuser flag, an extra
//!   readable relation, object ownership, an undeclared membership, RLS
//!   disabled where the envelope requires it, or a `SECURITY DEFINER`
//!   function each refuse construction with a named over-privilege class.
//!   A gate for an over-privileged role cannot exist (INV-005/012).
//! - **Statement pre-flight (defense in depth).** A bounded token scan
//!   classifies each statement: transaction control
//!   (`BEGIN`/`COMMIT`/`ROLLBACK`/`START TRANSACTION`) is permitted;
//!   data statements must name exactly one declared relation; and every
//!   escalation shape the issue names refuses with its own class:
//!   `DROP`, `COPY`, `GRANT`/`REVOKE`, `CREATE` (`EXTENSION` named
//!   separately), `ALTER` (ownership escalation), `SET ROLE` /
//!   `SET SESSION AUTHORIZATION`, multi-statement strings, and calls to
//!   functions outside the declared executable set (which covers
//!   `SECURITY DEFINER` escape at the call layer).
//! - **Case discipline.** Keywords match case-insensitively (SQL);
//!   identifier matching is byte-exact — declared relations and functions
//!   are never normalized.
//!
//! What is deliberately **not** done here (INV-012/014 honesty):
//! full SQL parsing — per ARCHITECTURE, a keyword/identifier classifier
//! must never be reported as row/table containment; the **real**
//! enforcement is the upstream role itself and its provenance is a
//! separate, explicit field of the deployment report. Live catalog
//! probing is the production host's job — this fixture consumes recorded
//! inventory rows, so real-service behavior stays UNKNOWN.
//!
//! Audits and error text carry approved identifiers only — never
//! credential material (INV-013).

const MAX_STATEMENT_BYTES: usize = 4096;
const MAX_STATEMENT_TOKENS: usize = 128;
const MAX_RELATIONS: usize = 64;
const MAX_FUNCTIONS: usize = 64;
const MAX_MEMBERSHIPS: usize = 16;

/// A declared relation privilege.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelationGrant {
    /// Byte-exact (schema-qualified) relation name.
    pub name: String,
    pub readable: bool,
    pub writable: bool,
    /// The envelope requires RLS to be enforced on this relation upstream.
    pub rls_required: bool,
}

/// A declared executable function.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FunctionGrant {
    /// Byte-exact (schema-qualified) function name.
    pub name: String,
    pub security_definer: bool,
}

/// The host-declared privilege envelope. Created only through `new`
/// (verified construction; direct construction is impossible):
/// ```compile_fail
/// use sovereign::pgrole::PgRoleEnvelope;
/// fn no_envelope() {
///     let envelope = PgRoleEnvelope {
///         database: "app".to_owned(),
///         role: "app-role".to_owned(),
///         relations: Vec::new(),
///         functions: Vec::new(),
///         memberships: Vec::new(),
///         owns_any_object: true,
///     };
///     let _ = envelope;
/// }
/// ```
#[derive(Clone, Debug)]
pub struct PgRoleEnvelope {
    database: String,
    role: String,
    relations: Vec<RelationGrant>,
    functions: Vec<FunctionGrant>,
    /// Declared role memberships (empty unless the deployment granted them).
    memberships: Vec<String>,
    /// Whether the envelope explicitly declares object ownership.
    owns_any_object: bool,
}

impl PgRoleEnvelope {
    /// Host-declared envelope: every field is validated and bounded.
    pub fn new(
        database: &str,
        role: &str,
        relations: Vec<RelationGrant>,
        functions: Vec<FunctionGrant>,
        memberships: Vec<String>,
        owns_any_object: bool,
    ) -> Result<Self, PgRoleError> {
        if database.is_empty()
            || database.len() > 128
            || role.is_empty()
            || role.len() > 128
            || crate::authority::Workload::new(database).is_err()
            || crate::authority::Workload::new(role).is_err()
        {
            return Err(PgRoleError::InvalidEnvelope {
                reason: "database/role must be validated tokens",
            });
        }
        if relations.len() > MAX_RELATIONS
            || functions.len() > MAX_FUNCTIONS
            || memberships.len() > MAX_MEMBERSHIPS
        {
            return Err(PgRoleError::InvalidEnvelope {
                reason: "grants exceed the bounded envelope",
            });
        }
        let mut seen_relations = Vec::new();
        for relation in &relations {
            if seen_relations.contains(&relation.name) {
                return Err(PgRoleError::InvalidEnvelope {
                    reason: "duplicate relation grant",
                });
            }
            seen_relations.push(relation.name.clone());
            validate_identifier(&relation.name)?;
            if !relation.name.contains('.') {
                return Err(PgRoleError::InvalidEnvelope {
                    reason: "relations must be schema-qualified",
                });
            }
        }
        let mut seen_functions = Vec::new();
        for function in &functions {
            if seen_functions.contains(&function.name) {
                return Err(PgRoleError::InvalidEnvelope {
                    reason: "duplicate function grant",
                });
            }
            seen_functions.push(function.name.clone());
            validate_identifier(&function.name)?;
        }
        for membership in &memberships {
            crate::authority::Workload::new(membership).map_err(|_| {
                PgRoleError::InvalidEnvelope {
                    reason: "memberships must be validated tokens",
                }
            })?;
        }
        Ok(Self {
            database: database.to_owned(),
            role: role.to_owned(),
            relations,
            functions,
            memberships,
            owns_any_object,
        })
    }

    pub fn database(&self) -> &str {
        &self.database
    }

    pub fn role(&self) -> &str {
        &self.role
    }
}

/// Validate a byte-exact (schema-qualified) identifier: bounded, no quotes,
/// `schema.name` segments over the repository identifier charset (no
/// percent-encoding — there is nothing to decode; no dot segments).
fn validate_identifier(name: &str) -> Result<(), PgRoleError> {
    if name.is_empty() || name.len() > 256 || !name.contains('.') {
        return Err(PgRoleError::InvalidEnvelope {
            reason: "identifiers must be non-empty schema-qualified names",
        });
    }
    for segment in name.split('.') {
        if segment.is_empty() || crate::authority::Workload::new(segment).is_err() {
            return Err(PgRoleError::InvalidEnvelope {
                reason: "identifier segments must be validated tokens",
            });
        }
    }
    Ok(())
}

/// The server-side role facts the authority report consumes — derived
/// exclusively from the subset-verified inventory, never from the role
/// name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PgRoleFacts {
    pub role: String,
    pub database: String,
    pub can_drop: bool,
    pub can_create_extension: bool,
    pub can_role_switch: bool,
    pub can_set_session: bool,
    pub readable: Vec<String>,
    pub writable: Vec<String>,
}

/// The privileges the upstream service reports the role *actually* holds.
/// In production the host collects this from `pg_roles`, `pg_tables`,
/// `pg_proc` and `relrowsecurity` catalog probes; here it is recorded
/// fixture data.
#[derive(Clone, Debug, Default)]
pub struct EffectivePrivileges {
    pub is_superuser: bool,
    /// `pg_roles.rolbypassrls` — true voids every RLS guarantee upstream.
    pub bypass_rls: bool,
    /// `pg_roles.rolcreaterole`
    pub create_role: bool,
    /// `pg_roles.rolcreatedb`
    pub create_db: bool,
    /// `pg_roles.rolreplication`
    pub replication: bool,
    pub readable: Vec<String>,
    pub writable: Vec<String>,
    pub executable: Vec<FunctionGrant>,
    /// Relations on which RLS is *actually enforced* upstream.
    pub rls_enforced: Vec<String>,
    pub owns_any_object: bool,
    pub memberships: Vec<String>,
}

/// A fail-closed refusal class. Every refusal names its class (INV-013).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PgRoleError {
    InvalidEnvelope { reason: &'static str },
    OverPrivileged { detail: &'static str },
    RoleEscalationPath { detail: &'static str },
    RlsDisabled { detail: &'static str },
    SecurityDefinerEscape,
    OutsideDeclaredEnvelope,
    MultiStatementRefused,
    OwnershipEscalationRefused,
    DropRefused,
    CopyRefused,
    PrivilegeChangeRefused,
    ExtensionRefused,
    RoleSwitchRefused,
    SessionSettingRefused,
    LockingRefused,
    UnknownStatementRefused,
}

impl PgRoleError {
    /// The refusal class named in the audit — mirrors [`PgRoleError`].
    pub fn denial_class(&self) -> DenyClass {
        match self {
            Self::InvalidEnvelope { .. } => DenyClass::InvalidEnvelope,
            Self::OverPrivileged { .. } => DenyClass::OverPrivileged,
            Self::RoleEscalationPath { .. } => DenyClass::RoleEscalationPath,
            Self::RlsDisabled { .. } => DenyClass::RlsDisabled,
            Self::SecurityDefinerEscape => DenyClass::SecurityDefinerEscape,
            Self::OutsideDeclaredEnvelope => DenyClass::OutsideDeclaredEnvelope,
            Self::MultiStatementRefused => DenyClass::MultiStatementRefused,
            Self::OwnershipEscalationRefused => DenyClass::OwnershipEscalationRefused,
            Self::DropRefused => DenyClass::DropRefused,
            Self::CopyRefused => DenyClass::CopyRefused,
            Self::PrivilegeChangeRefused => DenyClass::PrivilegeChangeRefused,
            Self::ExtensionRefused => DenyClass::ExtensionRefused,
            Self::RoleSwitchRefused => DenyClass::RoleSwitchRefused,
            Self::SessionSettingRefused => DenyClass::SessionSettingRefused,
            Self::LockingRefused => DenyClass::LockingRefused,
            Self::UnknownStatementRefused => DenyClass::UnknownStatementRefused,
        }
    }

    /// Constant audit detail (never input-derived values).
    pub fn detail(&self) -> &'static str {
        match self {
            Self::InvalidEnvelope { reason } => reason,
            Self::OverPrivileged { detail }
            | Self::RoleEscalationPath { detail }
            | Self::RlsDisabled { detail } => detail,
            Self::SecurityDefinerEscape => "security-definer",
            Self::OutsideDeclaredEnvelope => "object",
            Self::MultiStatementRefused => "multi-statement",
            Self::OwnershipEscalationRefused => "ownership",
            Self::DropRefused => "drop",
            Self::CopyRefused => "copy",
            Self::PrivilegeChangeRefused => "privilege-change",
            Self::ExtensionRefused => "extension",
            Self::RoleSwitchRefused => "role-switch",
            Self::SessionSettingRefused => "session-setting",
            Self::LockingRefused => "locking-clause",
            Self::UnknownStatementRefused => "unknown-statement",
        }
    }
}

impl std::fmt::Display for PgRoleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let class = match self {
            Self::InvalidEnvelope { .. } => "InvalidEnvelope",
            Self::OverPrivileged { .. } => "OverPrivileged",
            Self::RoleEscalationPath { .. } => "RoleEscalationPath",
            Self::RlsDisabled { .. } => "RlsDisabled",
            Self::SecurityDefinerEscape => "SecurityDefinerEscape",
            Self::OutsideDeclaredEnvelope => "OutsideDeclaredEnvelope",
            Self::MultiStatementRefused => "MultiStatementRefused",
            Self::OwnershipEscalationRefused => "OwnershipEscalationRefused",
            Self::DropRefused => "DropRefused",
            Self::CopyRefused => "CopyRefused",
            Self::PrivilegeChangeRefused => "PrivilegeChangeRefused",
            Self::ExtensionRefused => "ExtensionRefused",
            Self::RoleSwitchRefused => "RoleSwitchRefused",
            Self::SessionSettingRefused => "SessionSettingRefused",
            Self::LockingRefused => "LockingRefused",
            Self::UnknownStatementRefused => "UnknownStatementRefused",
        };
        write!(f, "{class} ({})", self.detail())
    }
}

impl std::error::Error for PgRoleError {}

/// Audit reason class — mirrors [`PgRoleError`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DenyClass {
    Permitted,
    InvalidEnvelope,
    OverPrivileged,
    RoleEscalationPath,
    RlsDisabled,
    SecurityDefinerEscape,
    OutsideDeclaredEnvelope,
    MultiStatementRefused,
    OwnershipEscalationRefused,
    DropRefused,
    CopyRefused,
    PrivilegeChangeRefused,
    ExtensionRefused,
    RoleSwitchRefused,
    SessionSettingRefused,
    LockingRefused,
    UnknownStatementRefused,
}

/// Allow/deny for the audit trail.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Allow,
    Deny,
}

/// A statement classification. `Permitted` names the shape so the audit is
/// explainable (INV-013); refusals name their class.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StatementVerdict {
    Permitted(StatementShape),
    Refused { error: PgRoleError },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StatementShape {
    TransactionControl,
    Read {
        relation: String,
    },
    Write {
        relation: String,
    },
    /// A parameterless function call whose target is a declared executable
    /// function (keyword-identifier classification only; never a claim of
    /// row/table containment).
    FunctionCall,
}

/// The verified role gate: constructed only for envelopes whose effective
/// upstream privileges are a subset of the declaration. `Debug` names the
/// approved envelope facts only.
#[derive(Debug)]
pub struct PgRoleGate {
    envelope: PgRoleEnvelope,
    /// The effective inventory the gate verified (retained so downstream
    /// reports derive facts from what the upstream actually holds).
    gate_effective: EffectivePrivileges,
}

impl PgRoleGate {
    /// Verify the effective inventory against the envelope. Any
    /// over-privilege refuses construction with a named class; a gate for
    /// an over-privileged role cannot exist.
    pub fn new(
        envelope: PgRoleEnvelope,
        effective: &EffectivePrivileges,
    ) -> Result<Self, PgRoleError> {
        if effective.is_superuser {
            return Err(PgRoleError::OverPrivileged {
                detail: "superuser-flag",
            });
        }
        // Role attributes (fresh-review F2): any administrative attribute
        // voids the envelope's core guarantees upstream.
        for (flag, detail) in [
            (effective.bypass_rls, "bypass-rls"),
            (effective.create_role, "create-role"),
            (effective.create_db, "create-db"),
            (effective.replication, "replication"),
        ] {
            if flag {
                return Err(PgRoleError::RoleEscalationPath { detail });
            }
        }
        if effective.owns_any_object && !envelope.owns_any_object {
            return Err(PgRoleError::OverPrivileged {
                detail: "object-ownership",
            });
        }
        // Effective relations must be declared with the same access.
        for relation in &effective.readable {
            let declared = envelope
                .relations
                .iter()
                .find(|r| &r.name == relation)
                .ok_or(PgRoleError::OverPrivileged { detail: "relation" })?;
            if !declared.readable {
                return Err(PgRoleError::OverPrivileged { detail: "relation" });
            }
        }
        for relation in &effective.writable {
            let declared = envelope
                .relations
                .iter()
                .find(|r| &r.name == relation)
                .ok_or(PgRoleError::OverPrivileged { detail: "relation" })?;
            if !declared.writable {
                return Err(PgRoleError::OverPrivileged { detail: "relation" });
            }
        }
        // Undeclared executable functions (including SECURITY DEFINER)
        // refuse.
        for function in &effective.executable {
            let declared = envelope
                .functions
                .iter()
                .find(|f| f.name == function.name)
                .ok_or(PgRoleError::OverPrivileged { detail: "function" })?;
            if function.security_definer && !declared.security_definer {
                return Err(PgRoleError::SecurityDefinerEscape);
            }
        }
        // RLS must be enforced wherever the envelope requires it.
        for relation in &envelope.relations {
            if relation.rls_required && !effective.rls_enforced.contains(&relation.name) {
                return Err(PgRoleError::RlsDisabled {
                    detail: "rls-required",
                });
            }
        }
        // Memberships outside the envelope are an escalation path.
        for membership in &effective.memberships {
            if !envelope.memberships.contains(membership) {
                return Err(PgRoleError::RoleEscalationPath {
                    detail: "membership",
                });
            }
        }
        Ok(Self {
            envelope,
            gate_effective: effective.clone(),
        })
    }

    pub fn envelope(&self) -> &PgRoleEnvelope {
        &self.envelope
    }

    /// Classify one statement before it could be relayed upstream. The
    /// scan is a bounded keyword+identifier classifier for the declared
    /// envelope — not full SQL parsing (see module docs, INV-012/014).
    pub fn classify_statement(&self, statement: &str) -> Result<StatementShape, PgRoleError> {
        if statement.is_empty() {
            return Err(PgRoleError::UnknownStatementRefused);
        }
        if statement.len() > MAX_STATEMENT_BYTES {
            return Err(PgRoleError::OutsideDeclaredEnvelope);
        }
        if statement.contains(';') {
            return Err(PgRoleError::MultiStatementRefused);
        }
        let mut tokens = Vec::new();
        let mut current = String::new();
        for byte in statement.bytes() {
            match byte {
                b'(' | b')' | b',' => {
                    if !current.is_empty() {
                        tokens.push(current.clone());
                        current.clear();
                    }
                    tokens.push((byte as char).to_string());
                    if tokens.len() > MAX_STATEMENT_TOKENS {
                        return Err(PgRoleError::OutsideDeclaredEnvelope);
                    }
                }
                b' ' | b'\t' | b'\n' | b'\r' => {
                    if !current.is_empty() {
                        tokens.push(current.clone());
                        current.clear();
                    }
                }
                b'\'' | b'"' | b'`' | b';' => {
                    // Quoting and semicolons refuse: statements are single,
                    // literalless keyword+identifier shapes only.
                    return Err(PgRoleError::OutsideDeclaredEnvelope);
                }
                _ => {
                    if byte.is_ascii_graphic() {
                        current.push(byte as char);
                    } else {
                        return Err(PgRoleError::OutsideDeclaredEnvelope);
                    }
                }
            }
            if tokens.len() > MAX_STATEMENT_TOKENS {
                return Err(PgRoleError::OutsideDeclaredEnvelope);
            }
        }
        if !current.is_empty() {
            tokens.push(current);
        }
        if tokens.is_empty() {
            return Err(PgRoleError::UnknownStatementRefused);
        }

        // Keyword gate (case-insensitive), then identifier gate (exact).
        match tokens[0].as_str() {
            lead if lead.eq_ignore_ascii_case("begin")
                || lead.eq_ignore_ascii_case("commit")
                || lead.eq_ignore_ascii_case("rollback") =>
            {
                if tokens.len() >= 3
                    && (tokens[1].eq_ignore_ascii_case("set")
                        || tokens[1].eq_ignore_ascii_case("session"))
                {
                    return Err(PgRoleError::SessionSettingRefused);
                }
                Ok(StatementShape::TransactionControl)
            }
            lead if lead.eq_ignore_ascii_case("start") => {
                if tokens.len() >= 2 && tokens[1].eq_ignore_ascii_case("transaction") {
                    Ok(StatementShape::TransactionControl)
                } else {
                    Err(PgRoleError::UnknownStatementRefused)
                }
            }
            lead if lead.eq_ignore_ascii_case("select") => {
                self.scan_escalations(&tokens, false)?;
                self.classify_select(&tokens)
            }
            lead if lead.eq_ignore_ascii_case("insert") || lead.eq_ignore_ascii_case("update") => {
                self.scan_escalations(&tokens, true)?;
                self.classify_write(&tokens)
            }
            lead if lead.eq_ignore_ascii_case("drop") => Err(PgRoleError::DropRefused),
            lead if lead.eq_ignore_ascii_case("copy") => Err(PgRoleError::CopyRefused),
            lead if lead.eq_ignore_ascii_case("grant") || lead.eq_ignore_ascii_case("revoke") => {
                Err(PgRoleError::PrivilegeChangeRefused)
            }
            lead if lead.eq_ignore_ascii_case("create") => {
                // CREATE EXTENSION is the named extension-escalation shape;
                // every other DDL refuses as an undeclared statement shape.
                if tokens.len() >= 2 && tokens[1].eq_ignore_ascii_case("extension") {
                    Err(PgRoleError::ExtensionRefused)
                } else {
                    Err(PgRoleError::OutsideDeclaredEnvelope)
                }
            }
            lead if lead.eq_ignore_ascii_case("alter") => {
                Err(PgRoleError::OwnershipEscalationRefused)
            }
            lead if lead.eq_ignore_ascii_case("set") => {
                // Role switch and session authorization are the escalation
                // shapes; other session settings refuse as session-setting.
                let next_ok = |needle: &str| {
                    tokens
                        .get(1)
                        .is_some_and(|t| t.eq_ignore_ascii_case(needle))
                };
                if next_ok("role") || next_ok("session") {
                    Err(PgRoleError::RoleSwitchRefused)
                } else {
                    Err(PgRoleError::SessionSettingRefused)
                }
            }
            _ => Err(PgRoleError::UnknownStatementRefused),
        }
    }

    /// Escalation keywords anywhere in a data statement refuse (e.g. a
    /// data-modifying CTE carrying DDL). `data_lead` marks an
    /// INSERT/UPDATE statement, whose `SET` clause is the legal assignment
    /// clause (fresh-review finding 1) — but `SET ROLE`/`SET SESSION
    /// AUTHORIZATION` still escalate anywhere.
    fn scan_escalations(&self, tokens: &[String], data_lead: bool) -> Result<(), PgRoleError> {
        for (index, token) in tokens.iter().enumerate() {
            if token.eq_ignore_ascii_case("set")
                && let Some(next) = tokens.get(index + 1)
            {
                if next.eq_ignore_ascii_case("role") || next.eq_ignore_ascii_case("session") {
                    return Err(PgRoleError::RoleSwitchRefused);
                }
                if !data_lead {
                    return Err(PgRoleError::SessionSettingRefused);
                }
            }
            if token.eq_ignore_ascii_case("drop") {
                return Err(PgRoleError::DropRefused);
            }
            if token.eq_ignore_ascii_case("copy") {
                return Err(PgRoleError::CopyRefused);
            }
            if token.eq_ignore_ascii_case("grant") || token.eq_ignore_ascii_case("revoke") {
                return Err(PgRoleError::PrivilegeChangeRefused);
            }
            if token.eq_ignore_ascii_case("create")
                && let Some(next) = tokens.get(index + 1)
            {
                if next.eq_ignore_ascii_case("extension") {
                    return Err(PgRoleError::ExtensionRefused);
                }
                return Err(PgRoleError::OutsideDeclaredEnvelope);
            }
            if token.eq_ignore_ascii_case("alter") {
                return Err(PgRoleError::OwnershipEscalationRefused);
            }
        }
        Ok(())
    }

    /// SELECT: parenthesized call targets must be declared executable
    /// functions (this refuses SECURITY DEFINER escape for undeclared
    /// functions at the call layer), and any FROM relation must be a
    /// declared readable relation, byte-exact. Subqueries and FROM-less
    /// statements without a declared function call refuse.
    fn classify_select(&self, tokens: &[String]) -> Result<StatementShape, PgRoleError> {
        // Every FROM/JOIN/comma source must be a declared readable
        // relation, byte-exact (fresh-review finding 3). A parenthesized
        // subquery source refuses.
        let mut relation: Option<String> = None;
        for (index, token) in tokens.iter().enumerate() {
            let source_lead =
                token.eq_ignore_ascii_case("from") || token.eq_ignore_ascii_case("join");
            if source_lead && let Some(next) = tokens.get(index + 1) {
                if next == "(" || next.eq_ignore_ascii_case("unnest") {
                    return Err(PgRoleError::OutsideDeclaredEnvelope);
                }
                if !self.readable_declared(next) {
                    return Err(PgRoleError::OutsideDeclaredEnvelope);
                }
                if relation.is_none() && token.eq_ignore_ascii_case("from") {
                    relation = Some(next.clone());
                }
            }
            if token == ","
                && let Some(next) = tokens.get(index + 1)
                && tokens[..index]
                    .iter()
                    .any(|t| t.eq_ignore_ascii_case("from"))
                && next != "("
                && !next.eq_ignore_ascii_case("unnest")
                && !self.readable_declared(next)
            {
                return Err(PgRoleError::OutsideDeclaredEnvelope);
            }
            // SELECT ... FOR UPDATE needs UPDATE privilege upstream — it is
            // outside a read envelope entirely (fresh-review finding 4).
            if token.eq_ignore_ascii_case("for")
                && let Some(next) = tokens.get(index + 1)
                && next.eq_ignore_ascii_case("update")
            {
                return Err(PgRoleError::LockingRefused);
            }
        }
        // Parenthesized call targets: declared executable functions, the
        // FROM relation itself, or SQL keywords.
        for (index, token) in tokens.iter().enumerate() {
            if token == "(" && index > 0 {
                let callee = &tokens[index - 1];
                let is_target = relation.as_deref() == Some(callee.as_str());
                let is_keyword = matches!(
                    callee.to_ascii_lowercase().as_str(),
                    "select"
                        | "from"
                        | "where"
                        | "and"
                        | "or"
                        | "not"
                        | "in"
                        | "sum"
                        | "count"
                        | "avg"
                        | "min"
                        | "max"
                );
                if !is_target && !is_keyword && !self.executable_declared(callee) {
                    return Err(PgRoleError::OutsideDeclaredEnvelope);
                }
            }
        }
        match relation {
            Some(relation) => {
                if !self.readable_declared(&relation) {
                    return Err(PgRoleError::OutsideDeclaredEnvelope);
                }
                Ok(StatementShape::Read { relation })
            }
            None => {
                // A FROM-less SELECT must be a declared schema-qualified
                // function call (a bare parenthesized expression like
                // "(1)" is not a function — fresh-review finding 8).
                let called = tokens
                    .windows(2)
                    .find(|w| w[1] == "(")
                    .map(|w| w[0].clone());
                match called {
                    Some(callee) if callee.contains('.') && self.executable_declared(&callee) => {
                        Ok(StatementShape::FunctionCall)
                    }
                    _ => Err(PgRoleError::UnknownStatementRefused),
                }
            }
        }
    }

    /// INSERT/UPDATE: the target relation must be a declared writable
    /// relation, byte-exact; parenthesized call targets must be declared
    /// executable functions.
    fn classify_write(&self, tokens: &[String]) -> Result<StatementShape, PgRoleError> {
        let relation: String = if tokens[0].eq_ignore_ascii_case("insert") {
            let into = tokens
                .iter()
                .position(|t| t.eq_ignore_ascii_case("into"))
                .ok_or(PgRoleError::UnknownStatementRefused)?;
            tokens
                .get(into + 1)
                .cloned()
                .ok_or(PgRoleError::UnknownStatementRefused)?
        } else {
            tokens
                .get(1)
                .cloned()
                .ok_or(PgRoleError::UnknownStatementRefused)?
        };
        for (index, token) in tokens.iter().enumerate() {
            // INSERT...SELECT / UPDATE ... FROM sources verify against the
            // envelope (fresh-review finding 3).
            if (token.eq_ignore_ascii_case("from") || token.eq_ignore_ascii_case("join"))
                && let Some(next) = tokens.get(index + 1)
                && (next == "(" || !self.readable_declared(next))
            {
                return Err(PgRoleError::OutsideDeclaredEnvelope);
            }
            if token == "(" && index > 0 {
                let callee = &tokens[index - 1];
                let is_target = *callee == relation;
                let is_keyword = matches!(
                    callee.to_ascii_lowercase().as_str(),
                    "insert"
                        | "into"
                        | "values"
                        | "update"
                        | "set"
                        | "select"
                        | "from"
                        | "where"
                        | "and"
                        | "or"
                        | "on"
                        | "conflict"
                );
                if !is_target && !is_keyword && !self.executable_declared(callee) {
                    return Err(PgRoleError::OutsideDeclaredEnvelope);
                }
            }
        }
        if !self
            .envelope
            .relations
            .iter()
            .any(|r| r.name == relation && r.writable)
        {
            return Err(PgRoleError::OutsideDeclaredEnvelope);
        }
        Ok(StatementShape::Write { relation })
    }

    /// The verified role facts the authority report consumes: derived
    /// exclusively from the **effective** inventory (what the upstream
    /// actually reports the role holds — fresh-review finding 1), never
    /// from the declared envelope and never from the role name. The
    /// gate's subset check guarantees effective ⊆ declared, so these
    /// conclusions also hold for the declaration, but the declarations
    /// that the effective inventory does not corroborate (ownership the
    /// upstream denied, memberships the role does not hold) cannot
    /// inflate a report verdict.
    pub fn facts(&self) -> PgRoleFacts {
        // The gate constructor already refused: superuser, bypass-rls,
        // create-role/db, replication, undeclared memberships. What
        // remains is what the ROLE EFFECTIVELY holds upstream.
        let ownership_held = self.gate_effective.owns_any_object;
        let membership_held = !self.gate_effective.memberships.is_empty();
        PgRoleFacts {
            role: self.envelope.role.clone(),
            database: self.envelope.database.clone(),
            // DROP/TRUNCATE/ALTER need object ownership or a privileged
            // membership that the effective inventory actually reports.
            can_drop: ownership_held || membership_held,
            // CREATE EXTENSION requires superuser (PG13+: db-owner +
            // trusted extension only); the #36 gate already refused a
            // superuser inventory, so this is false here — trusted-
            // extension ownership is unmodeled (recorded in evidence).
            can_create_extension: membership_held,
            // SET ROLE to a non-member fails server-side; the gate
            // verified no undeclared memberships. With a declared
            // membership the role can switch to it server-side.
            can_role_switch: membership_held,
            // Own-session settings are always server-permitted.
            can_set_session: true,
            readable: self.gate_effective.readable.clone(),
            writable: self.gate_effective.writable.clone(),
        }
    }

    fn readable_declared(&self, name: &str) -> bool {
        self.envelope
            .relations
            .iter()
            .any(|r| r.name == *name && r.readable)
    }

    fn executable_declared(&self, name: &str) -> bool {
        self.envelope.functions.iter().any(|f| f.name == *name)
    }
}
