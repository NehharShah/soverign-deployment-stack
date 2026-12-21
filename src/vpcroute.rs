#![forbid(unsafe_code)]
//! Native-VPC/provider-route alternative connectivity — the
//! replaceability counterpart to the 068 policy layer
//! (INV-001/002/005/008/009/010/014).
//!
//! Provider replaceability needs a working alternative that preserves
//! the SAME authority limits. This module composes THE SAME approved
//! policy artifacts (`tailscale::PrivateService`, `HostScopes`,
//! `TailnetPolicy`) through a second concrete provider route — no
//! generic trait, two concrete implementations.
//!
//! - **Same approved operation, compared scopes.** The parity
//!   comparison drives the same approved destination through both
//!   routes and requires equal records: same approved destination,
//!   same host scopes, same policy digest. A replacement cannot
//!   silently alter semantic authorization.
//! - **No silent CIDR widening.** A destination that matches the
//!   approved host's network neighborhood but not the approved host
//!   itself denies `CidrWideningDenied`; every other non-approved
//!   destination denies `ForeignServiceDenied`.
//! - **No exposed node management.** The scopes are reviewed claims
//!   bound by the SAME policy digest; a replacement provider cannot
//!   mint management surfaces beyond them.
//! - **Fail closed, no fallback.** Endpoint-ACL evidence expires into
//!   a refusing route exactly like the 068 layer; renewal requires
//!   the SAME policy digest and a strictly forward bound; no
//!   public-internet fallback surface exists (INV-002). RENEWAL
//!   DISCLOSURE (mirroring 068): the evidence is CALLER-ASSERTED in
//!   this layer — authenticity and live state are the provider
//!   control plane's job (the trusted base when the provider is
//!   enabled); the module enforces only the digest binding and the
//!   forward bound.
//! - **Honest status** (INV-014): the same DECLARED record and
//!   coverage discipline as 068, tagged with the provider identity by
//!   the caller.
//!
//! INV-015: nothing references a provider vendor.

use crate::tailscale::{AclEvidence, HostScopes, PrivateService, TailnetPolicy};

/// The one status a route record can carry (INV-014).
pub const DECLARED_STATUS: &str = "DECLARED";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VpcRouteError {
    /// The attempt targets a destination outside the approved service.
    ForeignServiceDenied,
    /// The attempt matches the approved service's network neighborhood
    /// but not the approved host: a widening attempt.
    CidrWideningDenied,
    /// The route's endpoint-ACL evidence expired.
    RouteAuthorityExpired,
    /// The content disagrees with the approved policy digest.
    PolicyDriftDenied,
    /// A route/policy surface carried unusable content.
    MalformedSurface,
}

impl std::fmt::Display for VpcRouteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ForeignServiceDenied => {
                write!(f, "the destination is not the approved service")
            }
            Self::CidrWideningDenied => write!(
                f,
                "the destination shares the approved service's network neighborhood; widening denies"
            ),
            Self::RouteAuthorityExpired => {
                write!(
                    f,
                    "the endpoint-ACL evidence expired; the route fails closed and no fallback exists"
                )
            }
            Self::PolicyDriftDenied => write!(
                f,
                "the authorization content differs from the approved policy digest"
            ),
            Self::MalformedSurface => {
                write!(f, "the route surface carries unusable content")
            }
        }
    }
}

impl std::error::Error for VpcRouteError {}

/// An endpoint for route attempts: a host string (kept verbatim) plus
/// the port. Validation matches the policy layer's discipline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointAttempt {
    host: String,
    port: u16,
}

impl EndpointAttempt {
    pub fn new(host: &str, port: u16) -> Result<Self, VpcRouteError> {
        let ok = !host.is_empty()
            && host.len() <= 128
            && host.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
            && !host.contains('*')
            && port != 0;
        if !ok {
            return Err(VpcRouteError::MalformedSurface);
        }
        Ok(Self {
            host: host.to_owned(),
            port,
        })
    }

    /// The attempted host (verbatim).
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The attempted port.
    pub fn port(&self) -> u16 {
        self.port
    }
}

/// The provider-side route for the approved connectivity, bound to the
/// SAME policy digest as the 068 layer. Private fields; no malformed
/// route can exist:
/// ```compile_fail
/// use sovereign::vpcroute::HostVpcRoute;
/// fn forge() {
///     let route = HostVpcRoute {
///         policy_digest: String::new(),
///     };
///     let _ = route;
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostVpcRoute {
    provider_tag: String,
    policy_digest: String,
    service: PrivateService,
    scopes: HostScopes,
    evidence_bound: u64,
    attempts: u64,
    allowed: u64,
}

/// The network-neighborhood discriminator: two dotted-quad hosts share
/// a neighborhood when their first three octets are equal (a /24 for
/// the fixtures this layer consumes); non-quad hosts compare verbatim.
fn same_neighborhood(a: &str, b: &str) -> bool {
    let octets = |value: &str| -> Option<Vec<u32>> {
        let parts: Vec<&str> = value.split('.').collect();
        if parts.len() != 4 {
            return None;
        }
        parts
            .iter()
            .map(|part| {
                // Digits only: u32::from_str also accepts a leading
                // '+' (and near-tautologies like leading zeros are
                // harmless, but '+10' would classify an invalid literal
                // into the widening class).
                if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
                    return None;
                }
                part.parse::<u32>().ok().filter(|octet| *octet <= 255)
            })
            .collect()
    };
    match (octets(a), octets(b)) {
        (Some(a_octets), Some(b_octets)) => a_octets[..3] == b_octets[..3],
        _ => a == b,
    }
}

impl HostVpcRoute {
    /// Enable the provider route bound to the SAME approved policy.
    pub fn enable(
        policy: &TailnetPolicy,
        provider_tag: &str,
        evidence: &AclEvidence,
    ) -> Result<Self, VpcRouteError> {
        let ok = !provider_tag.is_empty()
            && provider_tag.len() <= 64
            && provider_tag
                .bytes()
                .all(|byte| (0x20..=0x7e).contains(&byte))
            && !provider_tag.contains('*');
        if !ok {
            return Err(VpcRouteError::MalformedSurface);
        }
        Ok(Self {
            provider_tag: provider_tag.to_owned(),
            policy_digest: policy.policy_digest().to_owned(),
            service: policy.service().clone(),
            scopes: policy.scopes().clone(),
            evidence_bound: evidence.valid_until_tick(),
            attempts: 0,
            allowed: 0,
        })
    }

    /// The approved service (identical to the policy's).
    pub fn service(&self) -> &PrivateService {
        &self.service
    }

    /// The approved host scopes (identical to the policy's).
    pub fn scopes(&self) -> &HostScopes {
        &self.scopes
    }

    /// The bound policy digest.
    pub fn policy_digest(&self) -> &str {
        &self.policy_digest
    }

    /// The provider tag (recorded verbatim).
    pub fn provider_tag(&self) -> &str {
        &self.provider_tag
    }

    /// The live evidence bound.
    pub fn evidence_bound(&self) -> u64 {
        self.evidence_bound
    }

    /// Renew the endpoint-ACL evidence. RENEWAL DISCLOSURE: the
    /// evidence is CALLER-ASSERTED here — authenticity lives in the
    /// provider control plane (the trusted base); the module enforces
    /// the SAME policy digest and a strictly forward bound only.
    pub fn renew(
        &mut self,
        policy: &TailnetPolicy,
        evidence: &AclEvidence,
    ) -> Result<(), VpcRouteError> {
        if policy.policy_digest() != self.policy_digest {
            return Err(VpcRouteError::PolicyDriftDenied);
        }
        if evidence.valid_until_tick() <= self.evidence_bound {
            return Err(VpcRouteError::MalformedSurface);
        }
        self.evidence_bound = evidence.valid_until_tick();
        Ok(())
    }

    /// Attempt a route. The gate order is the boundary: expiry first
    /// (an outage grants nothing), then the approved-host comparison,
    /// then the CIDR-neighborhood widening discriminator.
    pub fn attempt(
        &mut self,
        request: &EndpointAttempt,
        now_tick: u64,
    ) -> Result<(), VpcRouteError> {
        self.attempts += 1;
        if now_tick >= self.evidence_bound {
            return Err(VpcRouteError::RouteAuthorityExpired);
        }
        if request.host == self.service.host() && request.port == self.service.port() {
            self.allowed += 1;
            return Ok(());
        }
        // Within the approved service's network neighborhood — a
        // neighbor host or a different port on the approved host — the
        // widening discriminator names the denial; everything else is
        // foreign.
        if same_neighborhood(&request.host, self.service.host()) {
            return Err(VpcRouteError::CidrWideningDenied);
        }
        Err(VpcRouteError::ForeignServiceDenied)
    }

    /// The accounting (lifetime-wide; renewal does not reset it).
    pub fn accounting(&self) -> (u64, u64) {
        (self.attempts, self.allowed)
    }

    /// The parity FACTS against the 068 layer: same approval means
    /// same destination, same scopes, same digest. Three independent
    /// equality facts a caller MUST compare — this module does not
    /// refuse on a false fact by itself (nothing here consumes it
    /// silently); callers that require parity assert on it, as the
    /// acceptance harness does.
    pub fn parity_with(&self, policy: &TailnetPolicy) -> (bool, bool, bool) {
        (
            self.service == *policy.service(),
            self.scopes == *policy.scopes(),
            self.policy_digest == *policy.policy_digest(),
        )
    }

    /// Require parity with the approved policy: refuses with
    /// `PolicyDriftDenied` when ANY of the three facts (destination,
    /// scopes, digest) differ. This is the consuming path for parity —
    /// callers that need the comparison to ENFORCE use this instead of
    /// discarding `parity_with` facts.
    pub fn require_parity(&self, policy: &TailnetPolicy) -> Result<(), VpcRouteError> {
        if self.parity_with(policy) != (true, true, true) {
            return Err(VpcRouteError::PolicyDriftDenied);
        }
        Ok(())
    }

    /// The honest run record (INV-014).
    pub fn run_record(&self) -> String {
        format!(
            "status: {DECLARED_STATUS}\nprovider: {} (verbatim tag)\nroute: gateway-only to one approved service ({}:{}), evidence bound <{}\nattempts: {}; allowed: {}\ncoverage: alternative-provider-same-authority-limits; guest-membership-absent; cidr-widening-denied; endpoint-acl-outage-fails-closed; no-public-fallback-surface; runtime-guest-isolation-not-claimed-here\n",
            self.provider_tag,
            self.service.host(),
            self.service.port(),
            self.evidence_bound,
            self.attempts,
            self.allowed,
        )
    }
}
