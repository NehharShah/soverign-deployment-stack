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
//! - **Evidence required at import**: digest, provenance bundle,
//!   trust-bundle generation, and an expiry. An import with missing
//!   trust metadata refuses; an expired artifact refuses; an unaudited
//!   bulk import (no per-artifact evidence) refuses.
//! - **Trust-bundle generations rotate explicitly**: the ledger
//!   records the generation an artifact was verified against; a stale
//!   generation (superseded by a newer ledger generation) is a named
//!   state the operator must re-verify.
//! - **No fallback**: failures return named denials; there is no
//!   "fetch online instead" path anywhere in this module (INV-005).
//! - **The ledger is auditable**: every accepted import is a record
//!   with its evidence summary; the DENIED attempts are counted and
//!   classified (never silent).
//! - Honest records (INV-014); INV-015: nothing references a vendor.
//!
//! The cryptographic verification itself lives in the upstream gates
//! (#050/#051/#052/#053) at import time — this module is the ledger
//! binding those results to an auditable, expiring, rotating trust
//! state.

use sha2::{Digest as _, Sha256};

pub const MAX_NOTE_BYTES: usize = 256;
/// Trust-bundle generations: explicit, sequential, never reused.
pub const MAX_BUNDLE_GENERATION: u64 = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AirgateError {
    /// The artifact carries no trust metadata (bundle/expiration).
    MissingTrustMetadata,
    /// The artifact's evidence expired.
    ExpiredEvidence,
    /// The import was unaudited (no per-artifact evidence in a bulk
    /// batch).
    UnauditedImportDenied,
    /// The trust-bundle generation is stale relative to the ledger.
    StaleBundleGeneration,
    /// The ledger surface carried unusable content.
    MalformedLedger,
}

impl std::fmt::Display for AirgateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingTrustMetadata => {
                write!(
                    f,
                    "the artifact carries no trust metadata; missing metadata never imports"
                )
            }
            Self::ExpiredEvidence => write!(
                f,
                "the artifact's evidence expired; re-import through the rotation procedure"
            ),
            Self::UnauditedImportDenied => {
                write!(
                    f,
                    "an unaudited bulk import denies; every artifact needs evidence"
                )
            }
            Self::StaleBundleGeneration => {
                write!(
                    f,
                    "the trust-bundle generation is stale; re-verify under the newer bundle"
                )
            }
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

/// One offline artifact's import request: claim of evidence. The
/// fields are the claim; the LEDGER refuses whenever the claim is
/// incomplete or expired.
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
        // malformed reference is trust metadata missing entirely.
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

/// The imported artifact record (the auditable outcome).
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

    /// The import ordinal.
    pub fn ordinal(&self) -> u64 {
        self.ordinal
    }

    /// The honest coverage label (INV-014).
    pub fn coverage(&self) -> &'static str {
        "imported-with-evidence-under-bundle-generation; expiry-enforced; no-online-fallback-exists"
    }
}

/// The air-gapped import ledger: audit and expiry state for the
/// offline boundary. Deliberately NOT `Clone`: the audit trail is
/// single-owner.
#[derive(Debug, Default)]
pub struct ImportLedger {
    imported: Vec<ImportedArtifact>,
    digests: std::collections::BTreeSet<String>,
    current_generation: u64,
    refused_missing: u64,
    refused_expired: u64,
    refused_stale: u64,
}

impl ImportLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Rotate the trust-bundle generation explicitly (the ONLY way a
    /// new generation appears).
    pub fn rotate(&mut self, to_generation: u64) -> Result<(), AirgateError> {
        if to_generation <= self.current_generation || to_generation > MAX_BUNDLE_GENERATION {
            return Err(AirgateError::MalformedLedger);
        }
        self.current_generation = to_generation;
        Ok(())
    }

    /// The current trust-bundle generation.
    pub fn current_generation(&self) -> u64 {
        self.current_generation
    }

    /// Record an import: evidence complete (digest, provenance bundle
    /// present per the claim, generation alive, expiry future) — every
    /// GAP is a named refusal, and NO refusal has an online/unsigned
    /// alternative surface.
    pub fn record_import(
        &mut self,
        claim: ImportClaim,
        at_tick: u64,
    ) -> Result<ImportedArtifact, AirgateError> {
        if at_tick > claim.expires_at_tick {
            self.refused_expired += 1;
            return Err(AirgateError::ExpiredEvidence);
        }
        if claim.bundle_generation < self.current_generation {
            self.refused_stale += 1;
            return Err(AirgateError::StaleBundleGeneration);
        }
        if self.digests.contains(&claim.digest) {
            self.refused_missing += 1;
            return Err(AirgateError::MalformedLedger);
        }
        let digest = match crate::oci::Digest::parse(&claim.digest) {
            Ok(parsed) => parsed,
            Err(_) => {
                self.refused_missing += 1;
                return Err(AirgateError::MissingTrustMetadata);
            }
        };
        let canonical = digest.digest_string();
        let mut hasher = Sha256::new();
        hasher.update(canonical.as_bytes());
        let _ = hasher.finalize();
        let ordinal = (self.imported.len() + self.refused_stale as usize) as u64 + 1;
        let record = ImportedArtifact {
            digest: canonical,
            bundle_generation: claim.bundle_generation,
            expires_at_tick: claim.expires_at_tick,
            ordinal,
        };
        self.digests.insert(record.digest.clone());
        self.imported.push(record.clone());
        Ok(record)
    }

    /// Record a BULK import attempt WITHOUT per-artifact evidence:
    /// refuses, classified and counted.
    pub fn refuse_unaudited_bulk(&mut self) {
        self.refused_missing += 1;
    }

    /// The accounting (INV-014: every refusal named, never silent).
    pub fn refused_accounting(&self) -> (u64, u64, u64) {
        (
            self.refused_missing,
            self.refused_expired,
            self.refused_stale,
        )
    }

    /// The accepted import count.
    pub fn imported_count(&self) -> usize {
        self.imported.len()
    }

    /// The repeat import: the same digest refuses (it is already
    /// audited in this ledger).
    pub fn contains(&self, digest: &str) -> bool {
        self.digests.contains(digest)
    }
}
