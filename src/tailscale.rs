#![forbid(unsafe_code)]
//! Optional host-side Tailscale-class private connectivity policy
//! (INV-001/002/005/008/009/010/014).
//!
//! Private service access is convenient WITHOUT granting a compromised
//! guest membership in the tailnet. This module is the HOST-side policy
//! and evidence layer over the provider API; the WireGuard/provider
//! control plane remains the trusted base when enabled (per
//! docs/enterprise/integrations.md: gateway route only, deny route
//! loss, no public fallback).
//!
//! - **One approved private service.** A route attempt against ANY
//!   other destination refuses (`ForeignServiceDenied`): member
//!   scanning and service enumeration wear a named class, and the
//!   approved set is never an allow-list widening surface.
//! - **Guest membership is structurally absent.** No function returns
//!   a node key, auth key or join token for the guest. The guest
//!   surface is the hardening record only — identity is
//!   host-established (INV-010), and the guest cannot self-assert a
//!   tailnet identity (INV-009/010).
//! - **ACL/grant evidence expires and fails closed.** Between
//!   renewal calls with honest evidence, an expired document denies
//!   every attempt (`RouteAuthorityExpired`) and a second attempt
//!   after expiry still refuses: there is NO public-internet fallback
//!   surface anywhere in this module (INV-002). RENEWAL DISCLOSURE:
//!   evidence is CALLER-ASSERTED in this layer — authenticity and
//!   live state are the provider API/daemon's job (the trusted base
//!   when enabled); renewal only enforces the APPROVED configuration
//!   digest and a strictly FORWARD evidence bound (a renewal can
//!   never shorten or reuse the recorded validity).
//! - **Scoped node surfaces.** Management and ingress scope claims
//!   travel on the policy as bounded validated claims; they never
//!   widen the workload ceiling (INV-008).
//! - **Honest status.** The route record is DECLARED with a coverage
//!   label naming what it does NOT claim (INV-014).
//!
//! INV-015: nothing references a provider vendor; the membership is
//! configuration the HOST consumes from any compatible daemon.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use sha2::{Digest as _, Sha256};

pub const MAX_SERVICE_NAME_BYTES: usize = 128;
pub const MAX_SCOPE_CLAIMS: usize = 16;
pub const MAX_CLAIM_BYTES: usize = 128;
/// The one status a route record can carry (INV-014).
pub const DECLARED_STATUS: &str = "DECLARED";
/// ACL/grant evidence validity: bounded, in ticks the caller provides.
pub const MAX_VALIDITY_TICKS: u64 = 3600;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TailnetError {
    /// The attempt targets a destination outside the approved service.
    ForeignServiceDenied,
    /// The route's ACL/grant evidence expired: the route fails closed.
    RouteAuthorityExpired,
    /// A policy/attempt surface carried unusable content.
    MalformedMembership,
}

impl fmt::Display for TailnetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ForeignServiceDenied => write!(
                f,
                "the destination is not the approved private service; scanning is a named denial"
            ),
            Self::RouteAuthorityExpired => {
                write!(
                    f,
                    "the ACL/grant evidence expired; the route fails closed and no fallback exists"
                )
            }
            Self::MalformedMembership => {
                write!(f, "the membership surface carries unusable content")
            }
        }
    }
}

impl Error for TailnetError {}

fn bounded_printable(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

/// THE one approved private service: name + reachable host + port.
/// Private fields; no malformed service can exist:
/// ```compile_fail
/// use sovereign::tailscale::PrivateService;
/// fn forge() {
///     let service = PrivateService {
///         name: String::new(),
///     };
///     let _ = service;
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateService {
    name: String,
    host: String,
    port: u16,
}

impl PrivateService {
    /// Validate a private service: bounded printable name and host, and
    /// a nonzero port.
    pub fn new(name: &str, host: &str, port: u16) -> Result<Self, TailnetError> {
        if !bounded_printable(name, MAX_SERVICE_NAME_BYTES)
            || !bounded_printable(host, MAX_SERVICE_NAME_BYTES)
            || name.contains('*')
            || host.contains('*')
            || port == 0
        {
            return Err(TailnetError::MalformedMembership);
        }
        Ok(Self {
            name: name.to_owned(),
            host: host.to_owned(),
            port,
        })
    }

    /// The service name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The reachable host (address or daemon-resolvable name).
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The reachable port.
    pub fn port(&self) -> u16 {
        self.port
    }
}

/// The scope of the HOST surfaces the policy opens: management and
/// ingress claims, bounded and validated. These are host-operation
/// scopes; they never widen workload authority (INV-008), and no
/// workload boundary is expressed here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostScopes {
    claims: BTreeMap<String, String>,
}

impl HostScopes {
    /// Validate scope claims: unique bounded names, bounded values, no
    /// wildcard content (a wildcard is a widening, not a scope).
    pub fn new(claims: Vec<(String, String)>) -> Result<Self, TailnetError> {
        if claims.len() > MAX_SCOPE_CLAIMS {
            return Err(TailnetError::MalformedMembership);
        }
        let mut map = BTreeMap::new();
        for (name, value) in claims {
            if !bounded_printable(&name, MAX_CLAIM_BYTES)
                || !bounded_printable(&value, MAX_CLAIM_BYTES)
                || name.contains('*')
                || value.contains('*')
                || map.insert(name, value).is_some()
            {
                return Err(TailnetError::MalformedMembership);
            }
        }
        Ok(Self { claims: map })
    }

    /// The scope claims (host-operation scopes only).
    pub fn claims(&self) -> &BTreeMap<String, String> {
        &self.claims
    }
}

/// The independently approved tailnet membership policy: exactly one
/// reachable private service, the host scopes, and the semantic
/// configuration digest over them (the identity a route attempt is
/// re-validated against).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TailnetPolicy {
    service: PrivateService,
    scopes: HostScopes,
    policy_digest: String,
}

impl TailnetPolicy {
    /// Approve a membership policy: one private service plus bounded
    /// host scopes. The digest binds the exact content.
    pub fn approve(service: PrivateService, scopes: HostScopes) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(
            format!(
                "service[{}]={}={}:{}\n",
                service.name.len(),
                service.name,
                service.host,
                service.port
            )
            .as_bytes(),
        );
        for (name, value) in scopes.claims() {
            hasher.update(format!("{}:{}={}\n", name.len(), name, value).as_bytes());
        }
        let policy_digest = hex(&hasher.finalize());
        Self {
            service,
            scopes,
            policy_digest,
        }
    }

    /// The approved service.
    pub fn service(&self) -> &PrivateService {
        &self.service
    }

    /// The approved host scopes.
    pub fn scopes(&self) -> &HostScopes {
        &self.scopes
    }

    /// The semantic configuration digest.
    pub fn policy_digest(&self) -> &str {
        &self.policy_digest
    }
}

/// ACL/grant evidence for renewing a route: an opaque bounded identity
/// plus the validity window the host records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AclEvidence {
    identity: String,
    valid_until_tick: u64,
}

impl AclEvidence {
    pub fn new(identity: &str, valid_until_tick: u64) -> Result<Self, TailnetError> {
        if !bounded_printable(identity, MAX_CLAIM_BYTES)
            || identity.contains('*')
            || valid_until_tick == 0
            || valid_until_tick > MAX_VALIDITY_TICKS
        {
            return Err(TailnetError::MalformedMembership);
        }
        Ok(Self {
            identity: identity.to_owned(),
            valid_until_tick,
        })
    }

    /// The evidence identity (recorded verbatim).
    pub fn identity(&self) -> &str {
        &self.identity
    }

    /// The tick until which this evidence held.
    pub fn valid_until_tick(&self) -> u64 {
        self.valid_until_tick
    }
}

/// The host-side route record: DECLARED connectivity to the ONE
/// approved service, alive only within its evidence validity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostTailscaleRoute {
    policy_digest: String,
    service: PrivateService,
    evidence: AclEvidence,
    attempts: u64,
    allowed: u64,
}

impl HostTailscaleRoute {
    /// Enable the route from the policy with initial evidence.
    pub fn enable(policy: &TailnetPolicy, evidence: AclEvidence) -> Self {
        Self {
            policy_digest: policy.policy_digest.clone(),
            service: policy.service.clone(),
            evidence,
            attempts: 0,
            allowed: 0,
        }
    }

    /// Renew the route's evidence. The evidence is CALLER-ASSERTED
    /// here (authenticity lives in the provider API/daemon — the
    /// disclosed trusted base); this layer enforces the approved
    /// configuration digest AND a strictly forward validity bound: a
    /// renewal can never shorten or reuse a recorded window. There is
    /// no renew-without-evidence path.
    pub fn renew(
        &mut self,
        policy: &TailnetPolicy,
        evidence: AclEvidence,
    ) -> Result<(), TailnetError> {
        if policy.policy_digest != self.policy_digest {
            return Err(TailnetError::MalformedMembership);
        }
        if evidence.valid_until_tick <= self.evidence.valid_until_tick {
            return Err(TailnetError::MalformedMembership);
        }
        self.evidence = evidence;
        Ok(())
    }

    /// Attempt a route to a requested destination. Only the ONE
    /// approved service passes, and only before the evidence expires;
    /// every other destination (and every expired attempt) is a named
    /// denial. Nothing here ever falls back to public reachability.
    pub fn attempt(
        &mut self,
        requested: &PrivateService,
        now_tick: u64,
    ) -> Result<&PrivateService, TailnetError> {
        self.attempts += 1;
        if now_tick >= self.evidence.valid_until_tick {
            return Err(TailnetError::RouteAuthorityExpired);
        }
        if requested.name != self.service.name
            || requested.host != self.service.host
            || requested.port != self.service.port
        {
            return Err(TailnetError::ForeignServiceDenied);
        }
        self.allowed += 1;
        Ok(&self.service)
    }

    /// The route's live evidence bound.
    pub fn evidence_bound(&self) -> (u64, u64) {
        (0, self.evidence.valid_until_tick)
    }

    /// The LIFETIME-WIDE attempt/allow accounting (renewals do not
    /// reset it: the numbers are the route's full history).
    pub fn accounting(&self) -> (u64, u64) {
        (self.attempts, self.allowed)
    }

    /// The guest surface: what a GUEST can obtain from this module.
    /// Nothing — no join token, no node key, no member list — so a
    /// compromised guest has nothing to consume. A caller asking for
    /// the guest surface receives the hardening record, never a
    /// credential:
    /// ```compile_fail
    /// use sovereign::tailscale::{TailnetPolicy, PrivateService, HostScopes, AclEvidence};
    /// fn mint_guest_token() {
    ///     // There is no API that expresses this: the membership the
    ///     // module can produce belongs to the HOST route only.
    ///     let policy = TailnetPolicy::approve(
    ///         PrivateService::new("svc", "10.77.0.1", 8443).unwrap(),
    ///         HostScopes::new(Vec::new()).unwrap(),
    ///     );
    ///     let guest_token = policy.guest_join_token();
    /// }
    /// ```
    pub fn guest_surface(&self) -> &'static str {
        "guest: no membership, no node key, no join token, no member list; identity remains host-established"
    }

    /// The honest run record (INV-014): status first; the approved
    /// host is rendered verbatim mid-line on a single line (bounded
    /// printable, no newline can forge a record line), and the
    /// coverage label names what is NOT claimed.
    pub fn run_record(&self) -> String {
        format!(
            "status: {DECLARED_STATUS}\nroute: gateway-only to one approved private service ({}:{}), evidence bound <{}\n{}\nattempts: {}; allowed: {}\ncoverage: host-side-gateway-route-only; guest-membership-absent; acl-grant-outage-fails-closed; no-public-fallback-surface; runtime-guest-isolation-not-claimed-here\n",
            self.service.host,
            self.service.port,
            self.evidence.valid_until_tick,
            self.guest_surface(),
            self.attempts,
            self.allowed,
        )
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
