//! Exact, validated authority data without a policy evaluator or wire format.
//!
//! Symbolic names are 1..=128 ASCII bytes, start and end with an alphanumeric
//! character, and otherwise contain only alphanumerics, `.`, `_` or `-`.
//! Consecutive dots are rejected. Names are case-sensitive and never normalized.
//! These internal references are not SPIFFE IDs, URLs, filesystem paths or cloud
//! resource identifiers. Converting those formats needs an explicit mapping.

use std::{error::Error, fmt, num::NonZeroU64};

const MAX_IDENTIFIER_BYTES: usize = 128;

/// Invalid input is rejected, never repaired or silently discarded.
///
/// Errors name the affected field or constraint, without echoing input values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValidationError {
    InvalidIdentifier { field: &'static str },
    ZeroLimit { constraint: &'static str },
    DuplicateConstraint { constraint: &'static str },
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidIdentifier { field } => write!(
                f,
                "{field} must be a 1..=128 byte ASCII symbol with alphanumeric ends, \
                 only alphanumerics, '.', '_' or '-', and no consecutive dots"
            ),
            Self::ZeroLimit { constraint } => write!(f, "{constraint} must be positive"),
            Self::DuplicateConstraint { constraint } => {
                write!(f, "{constraint} may appear only once")
            }
        }
    }
}

impl Error for ValidationError {}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Identifier(String);

impl Identifier {
    fn new(value: &str, field: &'static str) -> Result<Self, ValidationError> {
        let bytes = value.as_bytes();
        if bytes.is_empty()
            || bytes.len() > MAX_IDENTIFIER_BYTES
            || !bytes.first().is_some_and(u8::is_ascii_alphanumeric)
            || !bytes.last().is_some_and(u8::is_ascii_alphanumeric)
            || !bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            || value.contains("..")
        {
            return Err(ValidationError::InvalidIdentifier { field });
        }
        Ok(Self(value.to_owned()))
    }

    fn as_str(&self) -> &str {
        &self.0
    }
}

/// A logical workload name, not a host-attested identity or credential.
///
/// A workload cannot be used as an operation even if its spelling is identical:
/// ```compile_fail
/// use sovereign::authority::{Operation, Workload};
/// let operation: Operation = Workload::new("payments").unwrap();
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Workload(Identifier);

impl Workload {
    pub fn new(name: impl AsRef<str>) -> Result<Self, ValidationError> {
        Identifier::new(name.as_ref(), "workload").map(Self)
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

/// An exact symbolic action, without wildcard matching or implied sub-actions.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Operation(Identifier);

impl Operation {
    pub fn new(name: impl AsRef<str>) -> Result<Self, ValidationError> {
        Identifier::new(name.as_ref(), "operation").map(Self)
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

/// An exact logical resource within a namespace and owner/account scope.
///
/// All three fields participate in equality; no component is inferred or
/// concatenated into an ambiguous string. URI/path/prefix patterns are not
/// supported. The mapping from this reference to a service object is not trusted
/// merely because construction succeeds (see ADR-0004).
///
/// Private fields prevent bypassing validation:
/// ```compile_fail
/// use sovereign::authority::Resource;
/// let resource = Resource {
///     namespace: "".into(), owner: "".into(), name: "*".into(),
/// };
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Resource {
    namespace: Identifier,
    owner: Identifier,
    name: Identifier,
}

impl Resource {
    pub fn new(
        namespace: impl AsRef<str>,
        owner: impl AsRef<str>,
        name: impl AsRef<str>,
    ) -> Result<Self, ValidationError> {
        Ok(Self {
            namespace: Identifier::new(namespace.as_ref(), "resource.namespace")?,
            owner: Identifier::new(owner.as_ref(), "resource.owner")?,
            name: Identifier::new(name.as_ref(), "resource.name")?,
        })
    }

    pub fn namespace(&self) -> &str {
        self.namespace.as_str()
    }

    pub fn owner(&self) -> &str {
        self.owner.as_str()
    }

    pub fn name(&self) -> &str {
        self.name.as_str()
    }
}

/// Supported conjunctive limits on one capability invocation's payload bytes.
///
/// These are declarations, not an implementation of limits. A connector must
/// define its payload boundary and enforce every required limit or reject the
/// capability. No unknown-string variant or lossy conversion is provided.
/// Zero is rejected; it must not mean either unlimited or an implicit deny.
///
/// Direct construction also requires a positive value:
/// ```compile_fail
/// use sovereign::authority::Constraint;
/// let limit = Constraint::MaxRequestBytes(0);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Constraint {
    MaxRequestBytes(NonZeroU64),
    MaxResponseBytes(NonZeroU64),
}

impl Constraint {
    pub fn max_request_bytes(limit: u64) -> Result<Self, ValidationError> {
        NonZeroU64::new(limit)
            .map(Self::MaxRequestBytes)
            .ok_or(ValidationError::ZeroLimit {
                constraint: "max_request_bytes",
            })
    }

    pub fn max_response_bytes(limit: u64) -> Result<Self, ValidationError> {
        NonZeroU64::new(limit)
            .map(Self::MaxResponseBytes)
            .ok_or(ValidationError::ZeroLimit {
                constraint: "max_response_bytes",
            })
    }

    /// The canonical kind order of this constraint. Shared with the authority
    /// graph normaliser (pub(crate)) so exactly one definition of constraint
    /// ordering exists in the crate.
    pub(crate) fn kind(self) -> u8 {
        match self {
            Self::MaxRequestBytes(_) => 0,
            Self::MaxResponseBytes(_) => 1,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::MaxRequestBytes(_) => "max_request_bytes",
            Self::MaxResponseBytes(_) => "max_response_bytes",
        }
    }
}

/// A named declaration for one workload, operation and exact resource.
///
/// Knowing its name does not grant authority. Every field participates in
/// equality, including the declaration name. Constraints are a conjunction and
/// input order is irrelevant. Equality is not policy containment or equivalence
/// of the referenced upstream services. Empty constraints explicitly declare no
/// additional payload limits; they do not bypass future admission requirements.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Capability {
    name: Identifier,
    workload: Workload,
    operation: Operation,
    resource: Resource,
    constraints: Vec<Constraint>,
}

impl Capability {
    pub fn new(
        name: impl AsRef<str>,
        workload: Workload,
        operation: Operation,
        resource: Resource,
        constraints: impl IntoIterator<Item = Constraint>,
    ) -> Result<Self, ValidationError> {
        let name = Identifier::new(name.as_ref(), "capability.name")?;
        let mut unique: Vec<Constraint> = Vec::new();
        for constraint in constraints {
            if unique.iter().any(|c| c.kind() == constraint.kind()) {
                return Err(ValidationError::DuplicateConstraint {
                    constraint: constraint.name(),
                });
            }
            unique.push(constraint);
        }
        unique.sort_unstable_by_key(|c| c.kind());
        Ok(Self {
            name,
            workload,
            operation,
            resource,
            constraints: unique,
        })
    }

    pub fn name(&self) -> &str {
        self.name.as_str()
    }

    pub fn workload(&self) -> &Workload {
        &self.workload
    }

    pub fn operation(&self) -> &Operation {
        &self.operation
    }

    pub fn resource(&self) -> &Resource {
        &self.resource
    }

    pub fn constraints(&self) -> &[Constraint] {
        &self.constraints
    }
}

/// A decision value for a future evaluator. Valid declarations never imply Allow.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Decision {
    #[default]
    Deny,
    Allow,
}

/// Describes an enforcement boundary and its scope, without asserting evidence.
///
/// These variants are not scores, an assurance ladder, or evidence states.
/// Operation/resource semantics, network reachability and upstream role rights
/// are different boundaries, not interchangeable implementations. Constraint
/// coverage and whether a mechanism is active require separate evidence; neither
/// is implied by constructing this description. There is no default description.
///
/// Comparisons cannot rank these descriptions:
/// ```compile_fail
/// use sovereign::authority::EnforcementStrength;
/// fn stronger(a: EnforcementStrength, b: EnforcementStrength) -> bool { a > b }
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum EnforcementStrength {
    OperationAndResource {
        operation: Operation,
        resource: Resource,
    },
    NetworkDestination {
        destination: Resource,
    },
    UpstreamRole {
        role: Resource,
    },
}
