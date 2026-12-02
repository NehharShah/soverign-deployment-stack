#![forbid(unsafe_code)]
//! Declared-versus-enforced comparison (INV-001/004/005/011/012/014).
//!
//! The comparison layer for the authority report: given the declared
//! semantic authority (a method, a byte-exact literal path and the
//! resource per `#26`) and an adapter's enforcement claim, decide the
//! honest relationship:
//!
//! - **Semantic cover**: an adapter claim that enforces exactly the
//!   declared method/path agrees (the adapter refuses everything else).
//! - **Network-only downgrade (the issue's target)**: an adapter whose
//!   claim is raw TCP access to a host CANNOT stand in for a
//!   method+path capability. The comparison emits a **concrete
//!   wider-authority witness**: all methods, all paths on the host, no
//!   declared payload bound — the exact ARCHITECTURE/INV-012 example
//!   ("`POST /v1/payment_intents` must not silently become TCP access
//!   to all Stripe endpoints"), now with the widening enumerated.
//! - **Incomparable is UNKNOWN.** A different-method semantic claim, a
//!   different-path claim or an unmodeled mechanism returns Unknown —
//!   never equality, never a false downgrade, never a narrowing claim.
//! - **Semantic-only matching is byte-exact.** The enforced method/path
//!   must equal the declared values byte-for-byte (no case folding, no
//!   prefix/substring path games, no normalization) — the same
//!   discipline as the `#26`/`#30` gates.
//!
//! What is deliberately **not** done here: runtime probing of adapters,
//! live reachability and any enforcement itself — the comparison is
//! analysis over typed claims (INV-014: claims whose provenance is the
//! adapter's own registration; their real enforcement lives in their
//! connector issues). Redacted Display carries declared/enforced
//! identifiers and constant labels only (INV-013).

/// The declared semantic authority: exactly one method, one byte-preserved
/// literal path. Fields are private; construction validates the shape
/// (a malformed declared authority — which a raw struct could bias toward
/// a false Equal — cannot be compared):
/// ```compile_fail
/// use sovereign::enforce::DeclaredAuthority;
/// fn wildcard() {
///     let declared = DeclaredAuthority {
///         method: "WILDCARD-METHOD",
///         path: "*".to_owned(),
///     };
///     let _ = declared;
/// }
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeclaredAuthority {
    method: &'static str,
    path: String,
}

impl DeclaredAuthority {
    pub fn new(method: &'static str, path: impl Into<String>) -> Result<Self, CompareError> {
        let path = path.into();
        if method != "GET"
            && method != "POST"
            && method != "PUT"
            && method != "PATCH"
            && method != "DELETE"
            && method != "HEAD"
        {
            return Err(CompareError::InvalidDecl { detail: "method" });
        }
        if path.is_empty() || !path.starts_with('/') || path.len() > 512 {
            return Err(CompareError::InvalidDecl { detail: "path" });
        }
        if !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'~' | b'/'))
        {
            return Err(CompareError::InvalidDecl {
                detail: "path-charset",
            });
        }
        // The #26 connector grammar the comparison cites: the declared
        // literal path must be exactly what a conforming connector could
        // enforce — no empty segments (`//`), no trailing slash, no dot
        // segments to climb.
        if path.ends_with('/') || path.contains("//") {
            return Err(CompareError::InvalidDecl {
                detail: "segment-structure",
            });
        }
        if path[1..]
            .split('/')
            .any(|segment| segment == "." || segment == "..")
        {
            return Err(CompareError::InvalidDecl {
                detail: "dot-segment",
            });
        }
        Ok(Self { method, path })
    }

    pub fn method(&self) -> &'static str {
        self.method
    }

    pub fn path(&self) -> &str {
        &self.path
    }
}

/// The adapter's enforcement claim, typed — never parsed from text.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Enforcement {
    /// The adapter enforces exactly one method and one literal path
    /// (everything else refuses — e.g. an exact-match connector).
    Semantic { method: &'static str, path: String },
    /// The adapter supplies raw network access to the whole host: every
    /// method, every path, no declared payload bound. The downgrade
    /// witness source.
    NetworkOnly { host: String },
    /// The adapter's mechanism is outside the model; incomparable.
    Unknown { reason: &'static str },
}

/// A concrete wider-authority witness for a downgrade: what a network-only
/// adapter would actually supply in place of the declared capability.
#[derive(Clone, Eq, PartialEq)]
pub struct NetworkWitness {
    pub host: String,
    /// Every HTTP method the network channel carries.
    pub all_methods: bool,
    /// Every path on the host (the declared path constraint is lost).
    pub all_paths: bool,
    /// No declared request-size bound is enforceable at this layer.
    pub payload_bound_absent: bool,
}

impl NetworkWitness {
    /// The constant honest description (INV-013/014).
    pub fn description(&self) -> &'static str {
        "all methods, all paths on the host, and no declared payload bound"
    }
}

impl std::fmt::Debug for NetworkWitness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkWitness")
            .field("host", &self.host)
            .field("scope", &self.description())
            .finish()
    }
}

/// The comparison verdict.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Comparison {
    /// The enforcement claim covers exactly the declared authority.
    Equal,
    /// The enforcement supplies strictly wider authority than declared:
    /// the semantic constraint the deployment relies on is lost. The
    /// witness enumerates the widening concretely.
    Downgraded { witness: NetworkWitness },
    /// The relationship cannot be decided statically — UNKNOWN, never a
    /// false equality or a false downgrade.
    Unknown { reason: UnknownReason },
}

/// Why a comparison is UNKNOWN.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnknownReason {
    /// The enforcement claim is unmodeled.
    UnmodeledAdapter,
    /// The semantic claim differs from the declared authority in a way
    /// this comparison cannot order (different method or different path
    /// — incomparable, not a downgrade under INV-011: policy comparison
    /// refuses to guess the direction).
    SemanticMismatch,
}

impl UnknownReason {
    pub fn label(&self) -> &'static str {
        match self {
            Self::UnmodeledAdapter => "unmodeled-adapter",
            Self::SemanticMismatch => "semantic-mismatch",
        }
    }
}

/// A fail-closed comparison error: malformed declared/enforced input
/// refuses (never defaults to Equal).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CompareError {
    InvalidDecl { detail: &'static str },
    InvalidEnforcement { detail: &'static str },
}

impl CompareError {
    /// The constant class name.
    pub fn denial_class(&self) -> &'static str {
        match self {
            Self::InvalidDecl { .. } => "InvalidDecl",
            Self::InvalidEnforcement { .. } => "InvalidEnforcement",
        }
    }

    pub fn detail(&self) -> &'static str {
        match self {
            Self::InvalidDecl { detail } => detail,
            Self::InvalidEnforcement { detail } => detail,
        }
    }
}

impl std::fmt::Display for CompareError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let class = match self {
            Self::InvalidDecl { .. } => "InvalidDecl",
            Self::InvalidEnforcement { .. } => "InvalidEnforcement",
        };
        write!(f, "{class} ({})", self.detail())
    }
}

impl std::error::Error for CompareError {}

/// Compare the declared authority against the enforcement claim.
pub fn compare(
    declared: &DeclaredAuthority,
    enforcement: &Enforcement,
) -> Result<Comparison, CompareError> {
    // Enforcement claims are validated here (fresh-review finding F3):
    // a malformed semantic method/path or an empty network-only host is
    // an invalid claim — never an Equal, never a silent Downgrade.
    match enforcement {
        Enforcement::Semantic { method, path } => {
            if method != &"GET"
                && method != &"POST"
                && method != &"PUT"
                && method != &"PATCH"
                && method != &"DELETE"
                && method != &"HEAD"
            {
                return Err(CompareError::InvalidEnforcement { detail: "method" });
            }
            if path.is_empty() || !path.starts_with('/') || path.len() > 512 {
                return Err(CompareError::InvalidEnforcement { detail: "path" });
            }
            if !path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'~' | b'/'))
            {
                return Err(CompareError::InvalidEnforcement { detail: "path" });
            }
            // Semantic claims are byte-exact: equal only when both match
            // the declaration verbatim.
            if *method == declared.method() && path == declared.path() {
                Ok(Comparison::Equal)
            } else {
                Ok(Comparison::Unknown {
                    reason: UnknownReason::SemanticMismatch,
                })
            }
        }
        Enforcement::NetworkOnly { host } => {
            if host.is_empty() || host.len() > 253 {
                return Err(CompareError::InvalidEnforcement { detail: "host" });
            }
            Ok(Comparison::Downgraded {
                witness: NetworkWitness {
                    host: host.clone(),
                    all_methods: true,
                    all_paths: true,
                    payload_bound_absent: true,
                },
            })
        }
        Enforcement::Unknown { .. } => Ok(Comparison::Unknown {
            reason: UnknownReason::UnmodeledAdapter,
        }),
    }
}

/// Convenience: the downgrade witness text for reports (constant, no
/// invented query semantics).
pub fn downgrade_summary(witness: &NetworkWitness) -> &'static str {
    let _ = witness;
    "network-only adapter supplies strictly wider authority than the declared capability"
}
