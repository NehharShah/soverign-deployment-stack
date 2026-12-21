#![forbid(unsafe_code)]
//! Artifact-to-instance evidence binding: the TOCTOU gate
//! (INV-001/005/007/014).
//!
//! A check performed before a mutable lookup can validate different
//! bytes from those eventually executed. This module makes the
//! verification and the identity inseparable:
//!
//! - **Bind** requires all three identities to agree exactly at one
//!   moment: the verified digest (from the `#50` ingestion boundary),
//!   the digest the `#24` deployment grant approved
//!   (`grant.artifact_digest`), and the digest the operator policy
//!   demands. Any difference — and ever a single reusable tag — is a
//!   refusal, because the only accepted reference is a canonical
//!   `sha256:` digest (`oci::Digest::parse` refuses mutable tags).
//! - **The verification scope is recorded verbatim** on the binding
//!   (INV-014: which gates ran, their named conclusions, and what was
//!   NOT evaluated). An empty scope cannot bind; a launch without a
//!   recorded scope refuses with `MissingVerificationScope` — the
//!   mutable-substitution shape ("validate, then swap the lookup")
//!   denies by construction.
//! - **Launch consumes the binding EXACTLY ONCE** and charges the
//!   grant's budget (`Registry::spend` under the live epoch): a
//!   second launch from the same binding denies
//!   (`BindingAlreadyConsumed`), a revoked/stale grant denies
//!   (`GrantMismatch`), and a build-controlled runtime grant cannot
//!   appear — the binding carries no capability beyond launching
//!   under the already-approved grant.
//! - The durable ledger keeps consumed markers, so a re-presentation
//!   of a consumed binding cannot be laundered into a fresh one
//!   (fresh launches need fresh verifications).
//!
//! The grant's budget rules (`#48`) remain the only accounting source;
//! this ledger adds the exactly-once marker, never a second budget.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use crate::grant::GrantRegistry;
use crate::oci::Digest;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BindingError {
    /// This binding was already consumed by one launch.
    BindingAlreadyConsumed,
    /// The policy-approved digest differs from the verified digest.
    DigestMismatch,
    /// The digest arrived for launch with no recorded verification
    /// scope: the mutable-substitution shape.
    MissingVerificationScope,
    /// The grant is revoked, stale, unknown, or cannot pay for the
    /// launch.
    GrantMismatch,
    /// The verification-scope labels are malformed or empty.
    InvalidScope,
}

impl fmt::Display for BindingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BindingAlreadyConsumed => write!(
                f,
                "the binding was already consumed by one launch; a fresh launch needs a fresh verification"
            ),
            Self::DigestMismatch => {
                write!(
                    f,
                    "the policy-approved digest differs from the verified digest"
                )
            }
            Self::MissingVerificationScope => write!(
                f,
                "the digest was never bound by a recorded verification; launch refuses"
            ),
            Self::GrantMismatch => write!(
                f,
                "the grant cannot launch this artifact (revoked, stale, unknown, or budget-exhausted)"
            ),
            Self::InvalidScope => {
                write!(f, "the verification-scope labels are malformed or absent")
            }
        }
    }
}

impl Error for BindingError {}

/// The verbatim scope of one verification round: which gates ran and
/// their named conclusions. Gaps go in as explicit
/// `not-evaluated`-style labels; an empty scope cannot bind, and claim
/// names are unique.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationScope {
    claims: Vec<(String, String)>,
}

impl VerificationScope {
    pub fn bind(
        claims: impl IntoIterator<Item = (impl AsRef<str>, impl AsRef<str>)>,
    ) -> Result<Self, BindingError> {
        let mut claims: Vec<(String, String)> = claims
            .into_iter()
            .map(|(name, outcome)| {
                let readable = |value: &str| {
                    !value.is_empty()
                        && value.len() <= 128
                        && value.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
                };
                if !readable(name.as_ref()) || !readable(outcome.as_ref()) {
                    return Err(BindingError::InvalidScope);
                }
                Ok((name.as_ref().to_owned(), outcome.as_ref().to_owned()))
            })
            .collect::<Result<_, _>>()?;
        claims.sort();
        for pair in claims.windows(2) {
            if pair[0].0 == pair[1].0 {
                return Err(BindingError::InvalidScope);
            }
        }
        Ok(Self { claims })
    }

    pub fn claims(&self) -> &[(String, String)] {
        &self.claims
    }
}

/// The binding record for one verified digest tied to one grant
/// instance. Fields are private; bindings are created only by the
/// ledger's bind path:
/// ```compile_fail
/// use sovereign::binding::InstanceBinding;
/// use sovereign::oci::Digest;
/// fn forged() {
///     let binding = InstanceBinding {
///         digest: Digest::parse("sha256:0000000000000000000000000000000000000000000000000000000000000000").unwrap(),
///         grant_id: 1,
///     };
///     let _ = binding;
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstanceBinding {
    digest: Digest,
    grant_id: u64,
    /// The grant epoch at bind time: a launch under another epoch
    /// (renewal) refuses — the binding is only valid for the lifecycle
    /// state it was verified against.
    epoch: u64,
}

impl InstanceBinding {
    pub fn digest(&self) -> &Digest {
        &self.digest
    }

    pub fn grant_id(&self) -> u64 {
        self.grant_id
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }
}

/// The launch decision: the consumed binding plus the scope that
/// governed it. No capability beyond the grant is created.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchDecision {
    binding: InstanceBinding,
    scope: VerificationScope,
}

impl LaunchDecision {
    pub fn digest(&self) -> &Digest {
        &self.binding.digest
    }

    pub fn grant_id(&self) -> u64 {
        self.binding.grant_id
    }

    /// The verbatim verification scope that governed this launch.
    pub fn scope(&self) -> &VerificationScope {
        &self.scope
    }
}

/// The binding ledger: live bindings keyed by (grant, digest), plus
/// the consumed markers that make a binding exactly-once forever.
#[derive(Debug, Default)]
pub struct BindingLedger {
    bindings: BTreeMap<(u64, String), InstanceBinding>,
    scopes: BTreeMap<(u64, String), VerificationScope>,
    consumed: BTreeSet<(u64, String)>,
}

impl BindingLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Bind a verified digest to a grant instance. All three identities
    /// must agree at bind time: the verified digest, the grant's
    /// approved artifact digest, and the operator policy's demanded
    /// digest. The verification scope is required and recorded.
    pub fn bind(
        &mut self,
        registry: &GrantRegistry,
        grant_id: u64,
        verified_digest: &Digest,
        approved_digest: &Digest,
        scope: &VerificationScope,
    ) -> Result<InstanceBinding, BindingError> {
        if scope.claims().is_empty() {
            return Err(BindingError::InvalidScope);
        }
        let grant = registry
            .grant(grant_id)
            .map_err(|_| BindingError::GrantMismatch)?;
        if grant.epoch() == 0 {
            return Err(BindingError::GrantMismatch);
        }
        if grant.artifact_digest() != verified_digest.digest_string() {
            return Err(BindingError::DigestMismatch);
        }
        if verified_digest != approved_digest {
            return Err(BindingError::DigestMismatch);
        }
        let key = (grant_id, verified_digest.digest_string());
        if self.consumed.contains(&key) {
            // A consumed (grant, digest) pair can never bind again
            // under the same grant: a fresh launch requires a fresh
            // verification round.
            return Err(BindingError::BindingAlreadyConsumed);
        }
        let binding = InstanceBinding {
            digest: verified_digest.clone(),
            grant_id,
            epoch: grant.epoch(),
        };
        self.bindings.insert(key, binding.clone());
        self.scopes
            .insert((grant_id, verified_digest.digest_string()), scope.clone());
        Ok(binding)
    }

    /// Consume the binding for one launch, charging the grant's durable
    /// budget under its live epoch. The scope that governed the launch
    /// travels on the decision.
    pub fn launch(
        &mut self,
        registry: &mut GrantRegistry,
        grant_id: u64,
        digest: &Digest,
        scope: &VerificationScope,
    ) -> Result<LaunchDecision, BindingError> {
        if scope.claims().is_empty() {
            return Err(BindingError::InvalidScope);
        }
        let key = (grant_id, digest.digest_string());
        let Some(binding) = self.bindings.get(&key) else {
            return Err(self.absence_class(&key));
        };
        // The governing scope is the one RECORDED AT VERIFICATION TIME
        // (bind); a launch-time scope that differs from it is the
        // evidence-substitution shape — refuse, and carry only the
        // recorded one on the decision.
        let recorded_scope = &self.scopes[&key];
        if recorded_scope != scope {
            return Err(BindingError::InvalidScope);
        }
        let grant = registry
            .grant(grant_id)
            .map_err(|_| BindingError::GrantMismatch)?;
        if grant.epoch() == 0 {
            return Err(BindingError::GrantMismatch);
        }
        // The binding belongs to the lifecycle state it verified: a
        // renewal after binding moves the epoch forward while the
        // binding's epoch does not follow — launching under a NEW epoch
        // requires a fresh binding (fresh verification).
        if grant.epoch() != binding.epoch() {
            return Err(BindingError::GrantMismatch);
        }
        // Charge the launch against the durable budget BEFORE the
        // binding is consumed: a denied launch (revoked/stale/exhausted
        // grant) leaves the binding live — consumption happens only on
        // a fully successful launch.
        registry
            .spend(grant_id, grant.epoch(), 1)
            .map_err(|_| BindingError::GrantMismatch)?;
        let binding = self.bindings.remove(&key).expect("peeled above");
        self.consumed.insert(key.clone());
        self.scopes.remove(&key);
        Ok(LaunchDecision {
            binding,
            scope: scope.clone(),
        })
    }

    fn absence_class(&self, key: &(u64, String)) -> BindingError {
        if self.consumed.contains(key) {
            BindingError::BindingAlreadyConsumed
        } else {
            BindingError::MissingVerificationScope
        }
    }

    pub fn consumed_count(&self) -> u64 {
        self.consumed.len() as u64
    }

    pub fn live_count(&self) -> usize {
        self.bindings.len()
    }
}
