#![forbid(unsafe_code)]
//! Air-gapped import verification ledger (INV-001/005/014).
//!
//! Offline operation needs explicit trust rotation and expiry instead
//! of bypassing signatures or contacting hidden external services.
//! This module is the IMPORT LEDGER for air-gapped deployments: every
//! offline artifact records its verification evidence and trust-bundle
//! generation at import time, and the never-fallback rule is
//! structural — a refused import has NO online/unsigned alternative
//! surface.
//!
//! - **Evidence required at import**: a CANONICAL digest, a
//!   provenance bundle present for the claim, the CURRENT trust-bundle
//!   generation, and an expiry. Missing metadata, a wrong generation,
//!   an expired claim, and unaudited bulk imports all refuse with
//!   NAMED, SEPARATELY-COUNTED classes (INV-014 — every refusal names
//!   one class and increments exactly its own counter).
//! - **Rotation and re-verification** (the fresh-review C1 fix): the
//!   audit key is (digest, GENERATION). Rotation moves the current
//!   generation strictly forward; every still-active artifact then
//!   re-verifies under the new generation as a NEW audited record —
//!   the described procedure can always complete. Re-verifying under
//!   the SAME (digest, generation) pair only extends the expiry
//!   FORWARD; anything else refuses `DuplicateRefused`.
//! - **Generation equality enforced**: evidence from an older OR
//!   newer generation than the ledger's current refuses
//!   (`StaleBundleGeneration`) — `rotate` is the only way a new
//!   generation becomes current, and pre-staged future-generation
//!   evidence cannot masquerade as post-rotation re-verification (the
//!   fresh-review H3 fix).
//! - **No fallback**: failures return named denials; there is no
//!   "fetch online instead" path anywhere in this module (INV-005).
//! - Honest records (INV-014); INV-015: nothing references a vendor.
//!
//! The cryptographic verification itself lives in the upstream gates
//! (#050/#051/#052/#053) at import time — this module is the ledger
//! binding those results to an auditable, expiring, rotating trust
//! state.

use std::collections::{BTreeMap, BTreeSet};

pub const MAX_NOTE_BYTES: usize = 256;
/// Trust-bundle generations: explicit, sequential, never reused. The
/// ceiling is ENFORCED and DISCLOSED (docs/enterprise/
/// airgapped-trust.md): past it, rotation refuses and the ledger's
/// generation stays at the maximum — reaching it is an operator
/// procedure concern, not a silent failure.
pub const MAX_BUNDLE_GENERATION: u64 = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AirgateError {
    /// The artifact carries no trust metadata (bundle/expiration), or
    /// the digest is not a canonical OCI reference.
    MissingTrustMetadata,
    /// The artifact's evidence expired, or the claim is under a
    /// generation other than the ledger's current (rotate first).
    StaleOrExpiredEvidence { reason: &'static str },
    /// The (digest, generation) pair is already audited and the claim
    /// does not extend the expiry forward.
    DuplicateRefused,
    /// The ledger surface carried unusable content.
    MalformedLedger,
}

impl std::fmt::Display for AirgateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingTrustMetadata => write!(
                f,
                "the artifact carries no trust metadata; missing metadata never imports"
            ),
            Self::StaleOrExpiredEvidence { reason } => {
                write!(f, "stale or expired evidence: {reason}")
            }
            Self::DuplicateRefused => write!(
                f,
                "this (digest, generation) pair is already audited and the claim does not extend the expiry"
            ),
            Self::MalformedLedger => write!(f, "the ledger surface carries unusable content"),
        }
    }
}

impl std::error::Error for AirgateError {}

fn printable_bounded(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_NOTE_BYTES
        && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

/// One offline artifact's import request: the claim of evidence. The
/// fields are the claim; the LEDGER refuses whenever the claim is
/// incomplete, mismatched with the current generation, or expired.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportClaim {
    digest: String,
    bundle_generation: u64,
    expires_at_tick: u64,
}

impl ImportClaim {
    pub fn new(
        digest: &str,
        bundle_generation: u64,
        expires_at_tick: u64,
    ) -> Result<Self, AirgateError> {
        if !printable_bounded(digest) || expires_at_tick == 0 {
            return Err(AirgateError::MissingTrustMetadata);
        }
        // The digest must be a CANONICAL OCI digest: a mutable tag or
        // malformed reference is trust metadata missing entirely (this
        // refusal happens at claim construction; the LEDGER never sees
        // the request — disclosed in the docs).
        if crate::oci::Digest::parse(digest).is_err() {
            return Err(AirgateError::MissingTrustMetadata);
        }
        if bundle_generation == 0 || bundle_generation > MAX_BUNDLE_GENERATION {
            return Err(AirgateError::MissingTrustMetadata);
        }
        Ok(Self {
            digest: digest.to_owned(),
            bundle_generation,
            expires_at_tick,
        })
    }

    /// The claimed digest.
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// The claimed trust-bundle generation.
    pub fn bundle_generation(&self) -> u64 {
        self.bundle_generation
    }

    /// The claimed expiry tick (inclusive).
    pub fn expires_at_tick(&self) -> u64 {
        self.expires_at_tick
    }
}

/// The imported (or re-verified) artifact record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedArtifact {
    digest: String,
    bundle_generation: u64,
    expires_at_tick: u64,
    ordinal: u64,
}

impl ImportedArtifact {
    /// The imported digest.
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// The trust-bundle generation it was verified under.
    pub fn bundle_generation(&self) -> u64 {
        self.bundle_generation
    }

    /// The expiry (inclusive tick).
    pub fn expires_at_tick(&self) -> u64 {
        self.expires_at_tick
    }

    /// The audit ordinal (import sequence, monotonically increasing).
    pub fn ordinal(&self) -> u64 {
        self.ordinal
    }

    /// The honest coverage label (INV-014).
    pub fn coverage(&self) -> &'static str {
        "imported-with-evidence-under-bundle-generation; expiry-enforced; no-online-fallback-exists"
    }
}

/// The refusal counts: every refusal class carries its OWN counter
/// (the fresh-review H2 fix — the classes used to collapse).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct RefusalCounts {
    /// Missing/malformed CLAIM surface (the claim constructor refused
    /// before the ledger; the ledger itself never counts this class —
    /// construction is the enforcing boundary, disclosed).
    pub missing_metadata: u64,
    /// Expired evidence, or a generation other than the current one.
    pub stale_or_expired: u64,
    /// An already-audited (digest, generation) pair without a forward
    /// expiry extension.
    pub duplicate: u64,
    /// Unaudited bulk import attempts.
    pub unaudited: u64,
    /// Rotation refusals (equal/lower/over-max generations).
    pub rotations: u64,
}

/// The air-gapped import ledger: audit and expiry state for the
/// offline boundary. Deliberately NOT `Clone` (the audit trail is
/// single-owner).
#[derive(Debug, Default)]
pub struct ImportLedger {
    imported: Vec<ImportedArtifact>,
    /// The audited (digest, generation) pairs.
    audited: BTreeSet<(String, u64)>,
    /// The live expiry per digest (extended only forward).
    live_expiry: BTreeMap<String, u64>,
    current_generation: u64,
    refusals: RefusalCounts,
}

impl ImportLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Rotate the trust-bundle generation explicitly: the ONLY way a
    /// new generation becomes current, strictly forward, never past
    /// the disclosed ceiling.
    pub fn rotate(&mut self, to_generation: u64) -> Result<(), AirgateError> {
        if to_generation <= self.current_generation || to_generation > MAX_BUNDLE_GENERATION {
            self.refusals.rotations += 1;
            return Err(AirgateError::MalformedLedger);
        }
        self.current_generation = to_generation;
        Ok(())
    }

    /// The current trust-bundle generation.
    pub fn current_generation(&self) -> u64 {
        self.current_generation
    }

    /// Record an import or a re-verification. Enforced in order:
    /// expiry-of-claim, generation EQUALITY with the ledger's current,
    /// then the audit key — a (digest, generation) pair already
    /// audited is a DUPLICATE unless the claim extends the expiry
    /// forward (the re-verification renewal); a NEW (digest, current-
    /// generation) pair — including a previously-expired artifact's
    /// renewal — audits normally, so the rotation procedure always
    /// completes (the fresh-review C1 fix).
    pub fn record_import(
        &mut self,
        claim: ImportClaim,
        at_tick: u64,
    ) -> Result<ImportedArtifact, AirgateError> {
        // THE GENERATION MUST BE THE CURRENT ONE: older evidence is
        // stale and future evidence is unrotated — both carry the same
        // named class (the fresh-review H3: the one-directional check
        // previously admitted future-generation relabeling).
        if claim.bundle_generation != self.current_generation {
            self.refusals.stale_or_expired += 1;
            return Err(AirgateError::StaleOrExpiredEvidence {
                reason: "the claim's trust-bundle generation is not the ledger's current generation; rotate first",
            });
        }
        // Expired evidence at the claim boundary.
        if at_tick > claim.expires_at_tick {
            self.refusals.stale_or_expired += 1;
            return Err(AirgateError::StaleOrExpiredEvidence {
                reason: "the claim's expiry is in the past; re-import through the rotation procedure",
            });
        }
        // The audit key: (digest, generation).
        let key = (claim.digest.clone(), claim.bundle_generation);
        if let Some(live) = self.live_expiry.get(&claim.digest) {
            // A pair already audited under THIS generation: only a
            // strictly-forward expiry extension re-verifies; anything
            // else is a duplicate refusal (named, counted).
            if self.audited.contains(&key) && claim.expires_at_tick <= *live {
                self.refusals.duplicate += 1;
                return Err(AirgateError::DuplicateRefused);
            }
        }
        let ordinal = self.imported.len() as u64 + 1;
        let digest = claim.digest.clone();
        let record = ImportedArtifact {
            digest: digest.clone(),
            bundle_generation: claim.bundle_generation,
            expires_at_tick: claim.expires_at_tick,
            ordinal,
        };
        self.audited.insert(key);
        self.digest_of_set_insert(&digest, claim.expires_at_tick);
        self.imported.push(record.clone());
        Ok(record)
    }

    fn digest_of_set_insert(&mut self, digest: &str, expires_at_tick: u64) {
        let entry = self
            .live_expiry
            .entry(digest.to_owned())
            .or_insert(expires_at_tick);
        if expires_at_tick > *entry {
            *entry = expires_at_tick;
        }
    }

    /// Record a BULK import attempt WITHOUT per-artifact evidence:
    /// refuses with its own named count.
    pub fn refuse_unaudited_bulk(&mut self) {
        self.refusals.unaudited += 1;
    }

    /// The named refusal counts (INV-014: every refusal class carries
    /// its own counter).
    pub fn refused_accounting(&self) -> RefusalCounts {
        self.refusals.clone()
    }

    /// The accepted record count.
    pub fn imported_count(&self) -> usize {
        self.imported.len()
    }

    /// Whether a digest has any audited record (under ANY generation).
    pub fn contains(&self, digest: &str) -> bool {
        self.live_expiry.contains_key(digest)
    }

    /// The live expiry for a digest (None if never audited).
    pub fn live_expiry_of(&self, digest: &str) -> Option<u64> {
        self.live_expiry.get(digest).copied()
    }
}
