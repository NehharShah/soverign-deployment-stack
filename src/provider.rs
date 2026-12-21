#![forbid(unsafe_code)]
//! Provider semantic architecture, derived from the concrete
//! implementations (INV-001/005/006/007/011/012/014).
//!
//! The connectivity integrations (work items 068/069) EXIST first; the
//! shared surface below is the minimal semantic set the two concrete
//! adapters observably require — a generic trait was deliberately NOT
//! created, and no provider-specific vocabulary (tailnet routing, VPC
//! peers, WireGuard keys) appears in this core.
//!
//! - **Exactly three facts.** The approved destination, the bounded
//!   host scopes, and the approved configuration digest. Every claim a
//!   connectivity adapter needs in the CORE is one of these three;
//!   everything else stays in the adapter.
//! - **No weaker-adapter equivalence.** `require_equivalence` refuses
//!   unless digest, destination and scopes all match exactly: a
//!   scopes-subset adapter and a destination-widened adapter both deny
//!   with named classes. The digest is the arbiter — textual
//!   similarity is never equivalence (INV-006/011/012 adapters cannot
//!   silently redefine approval).
//! - **Derived from the concrete types.** `TailnetPolicy` (068) and
//!   `HostVpcRoute` (069) each state their approval as core facts; the
//!   identity (064) and telemetry (065) cases inform the hierarchical
//!   coverage note only (host-derived non-authoritative identity; a
//!   bounded channel), not generic interfaces.
//! - **Honest status** (INV-014).
//!
//! INV-015: nothing references a provider vendor.

use std::collections::BTreeMap;

use crate::tailscale::TailnetPolicy;
use crate::vpcroute::HostVpcRoute;

pub const MAX_SCOPE_BYTES: usize = crate::tailscale::MAX_CLAIM_BYTES;
/// The core vocabulary: the EXACT semantic facts in this module.
pub const FACTS_VOCABULARY: [&str; 3] = ["approved-destination", "host-scopes", "approval-digest"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProviderError {
    /// The candidate adapter matches neither the digest nor the exact
    /// scope/destination set: a weaker adapter is NOT equivalent.
    AdapterEquivalenceDenied,
    /// The vocabulary claim names a fact outside the core.
    ForeignVocabulary,
    /// A surface carried unusable content.
    MalformedSurface,
}

impl std::fmt::Display for ProviderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AdapterEquivalenceDenied => write!(
                f,
                "the adapters do not state the same authority facts; equivalence refuses"
            ),
            Self::ForeignVocabulary => {
                write!(f, "the vocabulary claim is outside the core's three facts")
            }
            Self::MalformedSurface => write!(f, "the provider surface carries unusable content"),
        }
    }
}

impl std::error::Error for ProviderError {}

fn is_private_service_shape(host: &str) -> bool {
    // A valid bounded printable host of the approved destination shape:
    // ONE destination, so a CIDR/mask shape (the widening) and
    // wildcards refuse. The concrete modules keep the parsing and
    // validation of their own wire forms.
    !host.is_empty()
        && host.len() <= MAX_SCOPE_BYTES
        && host.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
        && !host.contains('*')
        && !host.contains('/')
}

/// The core semantic facts the two concrete connectivity adapters state.
/// Private fields; no MALFORMED fact set can exist outside its
/// constructors. PROVENANCE DISCLOSURE: `state()` accepts any 64-hex
/// digest — the core verifies internal consistency of stated facts,
/// never that a digest was minted by a real approval; minting is the
/// concrete adapter's job:
/// ```compile_fail
/// use sovereign::provider::ConnectivityFacts;
/// fn forge() {
///     let facts = ConnectivityFacts {
///         approval_digest: String::new(),
///     };
///     let _ = facts;
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectivityFacts {
    approved_destination: (String, u16),
    host_scopes: BTreeMap<String, String>,
    approval_digest: String,
}

impl ConnectivityFacts {
    /// The core facts of a 068 policy.
    pub fn from_policy(policy: &TailnetPolicy) -> Self {
        Self {
            approved_destination: (policy.service().host().to_owned(), policy.service().port()),
            host_scopes: policy.scopes().claims().clone(),
            approval_digest: policy.policy_digest().to_owned(),
        }
    }

    /// The core facts of a 069 route (bound at enable to the SAME
    /// policy, so the digest is the approved one by construction).
    pub fn from_route(route: &HostVpcRoute) -> Self {
        Self {
            approved_destination: (route.service().host().to_owned(), route.service().port()),
            host_scopes: route.scopes().claims().clone(),
            approval_digest: route.policy_digest().to_owned(),
        }
    }

    /// Construct core facts DIRECTLY (an adapter-authoring path for
    /// future concrete providers): digest, destination host, port and
    /// scopes. The host shape is validated; the digest must look like
    /// the approved-configuration digest the concrete layers derive.
    pub fn state(
        approval_digest: &str,
        destination_host: &str,
        destination_port: u16,
        host_scopes: Vec<(String, String)>,
    ) -> Result<Self, ProviderError> {
        if approval_digest.len() != 64
            || !approval_digest.bytes().all(|byte| byte.is_ascii_hexdigit())
            || !is_private_service_shape(destination_host)
            || destination_port == 0
            || host_scopes.len() > 16
        {
            return Err(ProviderError::MalformedSurface);
        }
        let mut map = BTreeMap::new();
        for (name, value) in host_scopes {
            // Validation parity with the concrete scope layer: bounded
            // printable WITHOUT control bytes or wildcard content, on
            // both the name and the value (the fresh-review MEDIUM: a
            // weaker state() path could otherwise state wildcard or
            // multiline scope content the concrete layer refuses).
            let ok = !name.is_empty()
                && name.len() <= MAX_SCOPE_BYTES
                && name.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
                && !name.contains('*')
                && !value.is_empty()
                && value.len() <= MAX_SCOPE_BYTES
                && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
                && !value.contains('*')
                && map.insert(name, value).is_none();
            if !ok {
                return Err(ProviderError::MalformedSurface);
            }
        }
        Ok(Self {
            approved_destination: (destination_host.to_owned(), destination_port),
            host_scopes: map,
            approval_digest: approval_digest.to_owned(),
        })
    }

    /// The approved destination.
    pub fn approved_destination(&self) -> (&str, u16) {
        (&self.approved_destination.0, self.approved_destination.1)
    }

    /// The bounded host scopes.
    pub fn host_scopes(&self) -> &BTreeMap<String, String> {
        &self.host_scopes
    }

    /// The approved configuration digest.
    pub fn approval_digest(&self) -> &str {
        &self.approval_digest
    }

    /// Require EXACT equivalence between two adapters' stated facts:
    /// digest, destination and scopes must all match. A weaker adapter
    /// (a scopes subset, relaxed claims) or a widened destination is
    /// NOT an equivalent — textual similarity is never the arbiter.
    pub fn require_equivalence(a: &Self, b: &Self) -> Result<(), ProviderError> {
        if a.approval_digest != b.approval_digest
            || a.approved_destination != b.approved_destination
            || a.host_scopes != b.host_scopes
        {
            return Err(ProviderError::AdapterEquivalenceDenied);
        }
        Ok(())
    }

    /// The hierarchical coverage note (INV-014): the three core facts
    /// plus where the concrete cases stand — identity is host-derived
    /// and non-authoritative; telemetry is a bounded channel; no
    /// generic trait exists, and equivalence here is the digest's.
    pub fn coverage(&self) -> String {
        format!(
            "core-vocabulary={:?}; identity:host-derived-non-authoritative; telemetry:bounded-configured-channel; no-generic-trait:concrete-adapters-only; equivalence-by-approval-digest-and-exact-facts",
            FACTS_VOCABULARY
        )
    }

    /// The DECLARED statement record.
    pub fn run_record(&self) -> String {
        format!(
            "status: DECLARED\napproved-destination: {}:{}\nhost-scopes: {} named\napproval-digest: {}\ncoverage: {}\n",
            self.approved_destination.0,
            self.approved_destination.1,
            self.host_scopes.len(),
            self.approval_digest,
            self.coverage(),
        )
    }
}
