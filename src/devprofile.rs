#![forbid(unsafe_code)]
//! Sovereign dev: the explicit local isolation downgrade
//! (INV-001/005/014).
//!
//! Policy development must run without KVM, and the output must state
//! exactly what that costs. This module carries the DEGRADED local
//! profile:
//!
//! - **Status is the constant `DEGRADED`.** No green/complete/
//!   equivalent vocabulary exists anywhere in this module; a record
//!   from a dev run can never read as a production verification
//!   (INV-014).
//! - **Concrete differences are enumerated, not summarized.** The
//!   profile lists the specific production isolation columns that a
//!   local process does not have (jailed VMM boundary, virtio device
//!   specialization, frozen kernel/init image, vsock transport,
//!   per-guest cgroups) so the developer sees what is missing rather
//!   than a euphemism.
//! - **No fallback from production failure.** `activate` refuses
//!   (`FallbackDenied`) when the caller reports a production failure:
//!   a dev sandbox is an explicit first-class choice made BEFORE any
//!   run, never a rescue after production fails. Build-controlled
//!   runtime grants and tag-style references have no surface here at
//!   all.
//! - **Explicit request only.** Only `DevRequest::explicit` produces
//!   an activation; there is no ambient or inferred route in.
//! - INV-015: nothing references any provider.

use std::error::Error;
use std::fmt;

/// The one status this module can produce.
pub const DEGRADED_STATUS: &str = "DEGRADED";
/// Observation-surface bounds: dev-only, but the record must not be
/// forgeable through them.
pub const MAX_OBSERVATIONS: usize = 16;
pub const MAX_OBSERVATION_BYTES: usize = 256;

/// The concrete isolation differences between the local dev adapter
/// and the production guest pipeline, in display order.
pub const ISOLATION_DIFFERENCES: [(&str, &str); 5] = [
    (
        "kernel-boundary",
        "production: guest kernel isolated by KVM; dev: processes share the host kernel",
    ),
    (
        "vmm-jail",
        "production: firecracker under jailer with dropped privileges; dev: no VMM, no jail",
    ),
    (
        "root-image",
        "production: read-only digest-pinned root image; dev: host filesystem with developer privileges",
    ),
    (
        "transport",
        "production: vsock between guest and host; dev: plain loopback IPC",
    ),
    (
        "resource-control",
        "production: dedicated cgroups per guest; dev: developersession cgroups only",
    ),
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DevError {
    /// A dev adapter cannot be entered as a rescue from a production
    /// failure — the failure stays a failure.
    FallbackDenied,
    /// An observation violated the record-surface contract: unbounded
    /// length/count, control characters, escapes, a record-line prefix
    /// (status:/difference[/observation[), or equivalence vocabulary.
    InvalidObservation,
    /// The dev request must be explicit.
    ImplicitRequestDenied,
}

impl fmt::Display for DevError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FallbackDenied => write!(
                f,
                "a local dev adapter cannot rescue a production failure; the failure stays a failure"
            ),
            Self::InvalidObservation => write!(
                f,
                "an observation record carries unusable characters or length"
            ),
            Self::ImplicitRequestDenied => {
                write!(f, "the dev adapter is enterable only by explicit request")
            }
        }
    }
}

impl Error for DevError {}

/// The dev request: explicit-only. Private field; no ambient or
/// inferred request can exist:
/// ```compile_fail
/// use sovereign::devprofile::DevRequest;
/// fn ambient() {
///     let request = DevRequest {};
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevRequest {
    _explicit: (),
}

impl DevRequest {
    /// The explicit constructor: the CLI's dev command calls this and
    /// nothing else.
    pub fn explicit() -> Self {
        Self { _explicit: () }
    }
}

/// The DEGRADED local profile. Private fields; only the explicit
/// activation path produces one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalDevIsolation {
    request: DevRequest,
    observations: Vec<(String, String)>,
}

impl LocalDevIsolation {
    /// Enter the dev adapter: only an explicit request, NEVER as a
    /// fallback from a production failure.
    pub fn activate(
        request: DevRequest,
        production_failed: bool,
        observations: Vec<(String, String)>,
    ) -> Result<Self, DevError> {
        if production_failed {
            return Err(DevError::FallbackDenied);
        }
        // Record-surface contract (the fresh-review HIGH-1 fix): the
        // observations are bounded, printable-ASCII without control
        // characters, carry no record-line prefixes (a forged
        // `status:`/`difference[`/`observation[` line cannot ride the
        // channel), and no equivalence vocabulary — anything else
        // refuses. The status the record reports stays the module's
        // constant DEGRADED, whatever a caller wanted it to say.
        let reserved = ["status:", "difference[", "observation[", "production-equivalent"];
        if observations.len() > MAX_OBSERVATIONS {
            return Err(DevError::InvalidObservation);
        }
        for (name, value) in &observations {
            let ok = |value: &str| {
                !value.is_empty()
                    && value.len() <= MAX_OBSERVATION_BYTES
                    && value
                        .bytes()
                        .all(|byte| (0x20..=0x7e).contains(&byte))
                    && !reserved
                        .iter()
                        .any(|prefix| value.contains(prefix))
            };
            if !ok(name) || !ok(value) {
                return Err(DevError::InvalidObservation);
            }
        }
        let mut observations = observations;
        observations.sort();
        Ok(Self {
            request,
            observations,
        })
    }

    /// The status: the constant DEGRADED, always.
    pub fn status(&self) -> &'static str {
        DEGRADED_STATUS
    }

    /// The concrete isolation differences (production column vs dev
    /// column), in display order.
    pub fn isolation_differences(&self) -> &'static [(&'static str, &'static str)] {
        &ISOLATION_DIFFERENCES
    }

    /// The run's recorded observations (policy-iteration output). Dev
    /// records are evidence of policy WORK, never of isolation
    /// properties.
    pub fn observations(&self) -> &[(String, String)] {
        &self.observations
    }

    /// The honest run-record line: status first, degradation explicit.
    /// The record deliberately never contains the string
    /// "production-equivalent" in any form (the equivalence vocabulary
    /// is absent by construction; the test pins that).
    pub fn run_record(&self) -> String {
        let mut record = format!(
            "status: {DEGRADED_STATUS}\nisolation: local dev adapter (degraded; production equivalence not claimed)\n"
        );
        for (difference, detail) in ISOLATION_DIFFERENCES {
            record.push_str(&format!("difference[{difference}]: {detail}\n"));
        }
        for (name, value) in &self.observations {
            record.push_str(&format!("observation[{name}]: {value}\n"));
        }
        record
    }
}
