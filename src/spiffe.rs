#![forbid(unsafe_code)]
//! SPIFFE/SPIRE host-identity mapper (INV-001/003/005/010/012/013/014).
//!
//! Enterprise workload identity reuses existing SPIFFE trust domains
//! WITHOUT accepting guest-selected identities. Identity derives from
//! host/runtime facts the host attestor vouches for; the guest has no
//! vote (INV-010).
//!
//! - **Host-derived identity only.** A `HostSvid` is minted from the
//!   identity registry's authorization result — the mapper takes the
//!   host facts and the registry, never a guest-supplied identity. A
//!   self-asserted selector has no path into this module at all.
//! - **Scoped SVID.** The SPIFFE ID path is derived from the record
//!   (principal/instance) and its claims bind the policy digest:
//!   identity does NOT grant policy (INV-012/013 — every mapping is
//!   explainable, and authority does not inflate).
//! - **Federation is explicit.** Trust domains exist only through the
//!   approved registry; an unregistered domain and a non-approved
//!   bundle root refuse with the named classes.
//! - **The Workload API is restricted.** A mapper serves EXACTLY the
//!   workload it was opened for: a request for another workload's
//!   identity denies (`CrossWorkloadDenied`), and stale identities
//!   refuse after their bound tick (`StaleSvidDenied`).
//! - **Honest status** (INV-014): mapped identities are DECLARED
//!   records; SPIRE/attestor trust is the disclosed base when the
//!   verifier runs live.
//!
//! INV-015: nothing references a gRPC/SPIRE vendor; the SPIFFE ID
//! format and trust-domain semantics are all this layer consumes.

use sha2::{Digest as _, Sha256};

use crate::identity::{HostFacts, InstanceRegistry};

/// SPIFFE scheme prefix, per the SPIFFE ID specification.
pub const SPIFFE_SCHEME: &str = "spiffe://";
pub const MAX_TRUST_DOMAIN_BYTES: usize = 64;
pub const MAX_SVID_BYTES: usize = 512;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpiffeError {
    /// The identity was requested for a workload this mapper does not
    /// serve.
    CrossWorkloadDenied,
    /// The trust domain is not in the approved federation registry.
    TrustDomainDenied,
    /// The bundle root is not the approved root for the domain.
    BundleRootDenied,
    /// The identity passed its bound validity tick.
    StaleSvidDenied,
    /// A surface carried unusable content.
    MalformedIdentity,
    /// The underlying host facts do not authorize anymore.
    HostFactsDenied,
}

impl std::fmt::Display for SpiffeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CrossWorkloadDenied => {
                write!(f, "this Workload API surface serves exactly one workload")
            }
            Self::TrustDomainDenied => {
                write!(
                    f,
                    "the trust domain is not in the approved federation registry"
                )
            }
            Self::BundleRootDenied => {
                write!(
                    f,
                    "the bundle root is not the approved root for this domain"
                )
            }
            Self::StaleSvidDenied => write!(
                f,
                "the identity passed its bound validity; re-mapping from live host facts is required"
            ),
            Self::MalformedIdentity => write!(f, "the identity surface carries unusable content"),
            Self::HostFactsDenied => write!(
                f,
                "the host facts do not authorize any ACTIVE instance (unknown, superseded or revoked - the precise registry class is recorded at the authorization layer)"
            ),
        }
    }
}

impl std::error::Error for SpiffeError {}

/// Identity text: lowercase alphanumerics plus '-' and '.' (the SPIFFE
/// trust-domain charset - case variants would otherwise be registrable
/// as distinct domains), no leading separators.
fn digital_identity_text(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'.'
        })
        && !value.starts_with('-')
        && !value.starts_with('.')
}

/// An approved SPIFFE trust domain. Private fields; no wildcard or
/// scheme-bearing fake domain can exist:
/// ```compile_fail
/// use sovereign::spiffe::TrustDomain;
/// fn forge() {
///     let domain = TrustDomain {
///         name: String::new(),
///     };
///     let _ = domain;
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustDomain {
    name: String,
}

impl TrustDomain {
    /// Validate a trust domain: the SPIFFE format (reverse-DNS-ish,
    /// lowercase, no scheme, no wildcards).
    pub fn new(name: &str) -> Result<Self, SpiffeError> {
        if !digital_identity_text(name, MAX_TRUST_DOMAIN_BYTES) || name.contains('*') {
            return Err(SpiffeError::MalformedIdentity);
        }
        Ok(Self {
            name: name.to_owned(),
        })
    }

    /// The domain name.
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// The federation bundle root allow-list: one entry per approved
/// trust domain, each binding a bundle-root digest.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Federation {
    entries: Vec<(TrustDomain, String)>,
}

impl Federation {
    pub fn new() -> Self {
        Self::default()
    }

    /// Approve a trust domain's bundle root (the digest over the X.509
    /// root bundle bytes; the caller supplies bytes, this module
    /// digests them so no raw material is stored).
    pub fn approve(&mut self, domain: TrustDomain, bundle_root: &[u8]) -> Result<(), SpiffeError> {
        if bundle_root.is_empty() || bundle_root.len() > 4096 {
            return Err(SpiffeError::MalformedIdentity);
        }
        if self.entries.iter().any(|(existing, _)| existing == &domain) {
            return Err(SpiffeError::MalformedIdentity);
        }
        let mut hasher = Sha256::new();
        hasher.update(domain.name().as_bytes());
        hasher.update(b"|");
        hasher.update(bundle_root);
        self.entries.push((domain, hex(&hasher.finalize())));
        Ok(())
    }

    /// The approved bundle-root digest for the domain, if federated.
    pub fn bundle_root(&self, domain: &TrustDomain) -> Option<&str> {
        self.entries
            .iter()
            .find(|(existing, _)| existing == domain)
            .map(|(_, digest)| digest.as_str())
    }

    /// The number of federated domains.
    pub fn count(&self) -> usize {
        self.entries.len()
    }
}

/// The mapped scoped identity: a SPIFFE ID derived from the host
/// record, with the policy digest bound as a claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostSvid {
    spiffe_id: String,
    principal: String,
    instance_id: u64,
    generation: u64,
    policy_digest: String,
    valid_until_tick: u64,
}

impl HostSvid {
    /// The SPIFFE ID (scheme + domain + path).
    pub fn spiffe_id(&self) -> &str {
        &self.spiffe_id
    }

    /// The workload principal the identity maps.
    pub fn principal(&self) -> &str {
        &self.principal
    }

    /// The host-attested instance id.
    pub fn instance_id(&self) -> u64 {
        self.instance_id
    }

    /// The generation bound.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The policy-digest claim: identity does NOT grant policy.
    pub fn policy_digest_claim(&self) -> &str {
        &self.policy_digest
    }

    /// The validity bound (inclusive tick).
    pub fn valid_until_tick(&self) -> u64 {
        self.valid_until_tick
    }

    /// The verification against the federation registry: the identity's
    /// domain must be federated AND the bundle root must match. A
    /// caller presenting a wrong root denies with the named class.
    pub fn verify_federation(
        &self,
        domain: &TrustDomain,
        federation: &Federation,
        presented_root: &[u8],
    ) -> Result<(), SpiffeError> {
        // The domain check requires the PATH SEPARATOR, not a bare
        // prefix: two federated domains can be prefix-nested ("corp"
        // and "corp.example"), and a bare starts_with would verify a
        // "corp.example" SVID as domain "corp" when the caller
        // presents "corp"'s approved root (the fresh-review HIGH).
        if !self
            .spiffe_id
            .starts_with(&format!("{SPIFFE_SCHEME}{}/", domain.name()))
        {
            return Err(SpiffeError::TrustDomainDenied);
        }
        let Some(approved) = federation.bundle_root(domain) else {
            return Err(SpiffeError::TrustDomainDenied);
        };
        let mut hasher = Sha256::new();
        hasher.update(domain.name().as_bytes());
        hasher.update(b"|");
        hasher.update(presented_root);
        if hex(&hasher.finalize()) != approved {
            return Err(SpiffeError::BundleRootDenied);
        }
        Ok(())
    }

    /// Use the identity at a tick: past the bound, denied.
    pub fn use_at(&self, now_tick: u64) -> Result<(), SpiffeError> {
        if now_tick > self.valid_until_tick {
            return Err(SpiffeError::StaleSvidDenied);
        }
        Ok(())
    }
}

/// The Workload API surface for ONE workload: the mapper serves its
/// identity and nothing else.
#[derive(Clone, Debug, PartialEq)]
pub struct SvidMapper<'r> {
    registry: &'r InstanceRegistry,
    facts: HostFacts,
    domain: TrustDomain,
    valid_until_tick: u64,
}

impl<'r> SvidMapper<'r> {
    /// Open a mapper for a workload the host attestor vouches for. The
    /// facts must authorize in the registry AT MAPPING TIME — a mapper
    /// for unknown/revoked facts refuses to open.
    pub fn open(
        registry: &'r InstanceRegistry,
        facts: HostFacts,
        domain: TrustDomain,
        valid_until_tick: u64,
    ) -> Result<Self, SpiffeError> {
        registry
            .authorize(facts)
            .map_err(|_| SpiffeError::HostFactsDenied)?;
        if valid_until_tick == 0 {
            return Err(SpiffeError::MalformedIdentity);
        }
        Ok(Self {
            registry,
            facts,
            domain,
            valid_until_tick,
        })
    }

    /// Map the scoped SVID from LIVE host facts: the facts presented
    /// must be the mapper's OWN bound facts (a spoofed selector — any
    /// different tuple — refuses), the record must still be active,
    /// and the domain must be federated.
    pub fn map(
        &self,
        presented_facts: HostFacts,
        federation: &Federation,
        now_tick: u64,
    ) -> Result<HostSvid, SpiffeError> {
        if presented_facts != self.facts {
            return Err(SpiffeError::CrossWorkloadDenied);
        }
        if now_tick > self.valid_until_tick {
            return Err(SpiffeError::StaleSvidDenied);
        }
        if federation.bundle_root(&self.domain).is_none() {
            return Err(SpiffeError::TrustDomainDenied);
        }
        // Live re-authorization at every mapping (defense in depth:
        // under the current ownership model a mapper holds an immutable
        // registry borrow, so a mutation under it is a compile error -
        // this gate is what keeps the guarantee when shared ownership
        // is wired).
        let record = self
            .registry
            .authorize(self.facts)
            .map_err(|_| SpiffeError::HostFactsDenied)?;
        let spiffe_id = format!(
            "{SPIFFE_SCHEME}{}/workloads/{}",
            self.domain.name(),
            record.instance_id()
        );
        if spiffe_id.len() > MAX_SVID_BYTES {
            return Err(SpiffeError::MalformedIdentity);
        }
        Ok(HostSvid {
            spiffe_id,
            principal: record.principal().to_owned(),
            instance_id: record.instance_id(),
            generation: record.generation(),
            policy_digest: record.policy_digest().to_owned(),
            valid_until_tick: self.valid_until_tick,
        })
    }

    /// The domain this mapper serves.
    pub fn domain(&self) -> &TrustDomain {
        &self.domain
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
