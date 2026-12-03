#![forbid(unsafe_code)]
//! Explicit human approval before locking candidate authority
//! (INV-001/005/014).
//!
//! Inferred or edited policies need immutable approval, so post-review
//! changes cannot silently become production authority.
//!
//! - **Versions are caller-supplied labels; only the digest binds
//!   content.** A version number never substitutes for the review —
//!   the record reports the labels AS RECORDED and claims nothing
//!   more.
//! - **Approval binds the reviewed surface to an immutable version.**
//!   The reviewed authority is ONE digest over (config digest, provider
//!   allow-list, authority claims); locking re-derives the digest and
//!   any post-review change refuses (`ReviewedDiffersFromApproval`).
//!   An approval is never amended: a changed reviewed surface is a NEW
//!   review.
//! - **A machine's literal self-approval refuses.** The reviewer
//!   identity must be a bounded printable attribution string; empty,
//!   "auto", "system", "ci", "publisher" and case variants refuse (a
//!   derived name like "ci-bot" is NOT refused — the module binds the
//!   approval to the recorded reviewer string and to the exact
//!   digest; a stronger human-attestation anchor is future work and
//!   disclosed here).
//! - **Hidden provider widening denies.** The reviewed allow-list is
//!   the boundary: a locking authority naming ANY provider outside it
//!   refuses (`ProviderWideningDenied`), regardless of how the rest of
//!   the surface matches.
//! - **Honest outcomes.** A locked authority is the constant
//!   APPROVED-LOCKED with an explicit coverage label; nothing here
//!   grants runtime authority — admission stays with the grant
//!   registry (INV-014, and INV-001 by composition).
//!
//! INV-015: nothing references any provider.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

use sha2::{Digest as _, Sha256};

use crate::oci::Digest;

pub const MAX_PROVIDERS: usize = 8;
pub const MAX_CLAIMS: usize = 32;
pub const MAX_IDENTITY_BYTES: usize = 128;
/// The one status a locked authority can carry (INV-014).
pub const APPROVED_LOCKED_STATUS: &str = "APPROVED-LOCKED";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LockError {
    /// The locking authority differs from the reviewed digest: a
    /// post-review mutation cannot silently become authority.
    ReviewedDiffersFromApproval,
    /// The locking authority names a provider outside the reviewed
    /// allow-list.
    ProviderWideningDenied,
    /// No explicit human approval exists (a machine identity or an
    /// empty reviewer refused).
    AutoApprovalDenied,
    /// The approval was never recorded in the ledger for this surface.
    UnapprovedSurface,
    /// The reviewed surface is structurally unusable.
    MalformedSurface,
}

impl fmt::Display for LockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReviewedDiffersFromApproval => {
                write!(
                    f,
                    "the locking authority differs from what was reviewed; the review is not amendable"
                )
            }
            Self::ProviderWideningDenied => write!(
                f,
                "the authority names a provider outside the reviewed allow-list"
            ),
            Self::AutoApprovalDenied => {
                write!(
                    f,
                    "approval requires an explicit human reviewer; machine identities refuse"
                )
            }
            Self::UnapprovedSurface => {
                write!(
                    f,
                    "no approval covers this surface; nothing locks without a review"
                )
            }
            Self::MalformedSurface => {
                write!(f, "the reviewed surface is structurally unusable")
            }
        }
    }
}

impl Error for LockError {}

/// Reviewer identities that are really a machine's self-approval.
const MACHINE_REVIEWERS: [&str; 4] = ["auto", "system", "ci", "publisher"];

fn human_reviewer(reviewer: &str) -> bool {
    !reviewer.is_empty()
        && reviewer.len() <= MAX_IDENTITY_BYTES
        && reviewer.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
        && !MACHINE_REVIEWERS
            .iter()
            .any(|machine| reviewer.to_ascii_lowercase() == *machine)
}

fn bounded_printable_bounded(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

/// The reviewed authority surface: the exact content a human saw.
/// Private fields; no forged surface can exist:
/// ```compile_fail
/// use sovereign::lock::ReviewedAuthority;
/// fn forge() {
///     let reviewed = ReviewedAuthority {
///         reviewed_version: 1,
///     };
///     let _ = reviewed;
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewedAuthority {
    config: Digest,
    manifest: Digest,
    providers: Vec<String>,
    claims: Vec<(String, String)>,
    reviewed_version: u64,
    reviewed_digest: String,
}

impl ReviewedAuthority {
    /// Validate a reviewed surface: one config digest, one reviewed
    /// manifest digest, a bounded explicit provider allow-list, and
    /// bounded authority claims. The reviewed digest is derived HERE —
    /// the reviewer saw exactly this content.
    pub fn new(
        config: Digest,
        manifest: Digest,
        providers: Vec<String>,
        claims: Vec<(String, String)>,
        reviewed_version: u64,
    ) -> Result<Self, LockError> {
        if providers.len() > MAX_PROVIDERS || claims.len() > MAX_CLAIMS {
            return Err(LockError::MalformedSurface);
        }
        let mut seen_providers = BTreeSet::new();
        for provider in &providers {
            if !bounded_printable_bounded(provider) || !seen_providers.insert(provider.clone()) {
                return Err(LockError::MalformedSurface);
            }
        }
        let mut names = BTreeSet::new();
        for (name, outcome) in &claims {
            if !bounded_printable_bounded(name)
                || !bounded_printable_bounded(outcome)
                || !names.insert(name.clone())
            {
                return Err(LockError::MalformedSurface);
            }
        }
        let reviewed_digest = Self::digest_of(&config, &manifest, &providers, &claims);
        Ok(Self {
            config,
            manifest,
            providers,
            claims,
            reviewed_version,
            reviewed_digest,
        })
    }

    // The serialization is INJECTIVE: each section is count-prefixed
    // and each entry carries a section discriminator, so no re-split
    // of providers and claims can produce the same bytes (the
    // fresh-review HIGH: the sections were concatenated without a
    // boundary, so a provider entry could re-parse as a claim pair and
    // a mutated surface could lock under someone else's approval).
    fn digest_of(
        config: &Digest,
        manifest: &Digest,
        providers: &[String],
        claims: &[(String, String)],
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(config.digest_string().as_bytes());
        hasher.update(b"|\n");
        hasher.update(manifest.digest_string().as_bytes());
        hasher.update(b"|\n");
        hasher.update(format!("providers={};\n", providers.len()).as_bytes());
        for provider in providers {
            hasher.update(format!("p{}:{}", provider.len(), provider).as_bytes());
            hasher.update(b"|\n");
        }
        hasher.update(format!("claims={};\n", claims.len()).as_bytes());
        for (name, outcome) in claims {
            hasher.update(format!("n{}:{}|", name.len(), name).as_bytes());
            hasher.update(format!("o{}:{}|", outcome.len(), outcome).as_bytes());
        }
        hex(&hasher.finalize())
    }

    /// The config digest under review.
    pub fn config(&self) -> &Digest {
        &self.config
    }

    /// The reviewed manifest digest.
    pub fn manifest(&self) -> &Digest {
        &self.manifest
    }

    /// The reviewed provider allow-list.
    pub fn providers(&self) -> &[String] {
        &self.providers
    }

    /// The reviewed authority claims.
    pub fn claims(&self) -> &[(String, String)] {
        &self.claims
    }

    /// The digest the reviewer approved (over the whole surface).
    pub fn reviewed_digest(&self) -> &str {
        &self.reviewed_digest
    }

    /// The immutable reviewed version.
    pub fn reviewed_version(&self) -> u64 {
        self.reviewed_version
    }
}

/// The explicit human approval: binds the reviewed digest to an
/// immutable version. Private fields; no auto or anonymous approval
/// can exist:
/// ```compile_fail
/// use sovereign::lock::Approval;
/// fn forge() {
///     let approval = Approval {
///         reviewer: String::new(),
///     };
///     let _ = approval;
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approval {
    reviewer: String,
    reviewed_digest: String,
    reviewed_version: u64,
    approval_version: u64,
    reviewed_providers: Vec<String>,
}

impl Approval {
    /// The ONLY constructor: an explicit human act. Machine identities
    /// deny by construction; the approval binds the exact reviewed
    /// digest at the reviewed version.
    pub fn approve(
        reviewer: &str,
        reviewed: &ReviewedAuthority,
        approval_version: u64,
    ) -> Result<Self, LockError> {
        if !human_reviewer(reviewer) {
            return Err(LockError::AutoApprovalDenied);
        }
        Ok(Self {
            reviewer: reviewer.to_owned(),
            reviewed_digest: reviewed.reviewed_digest.clone(),
            reviewed_version: reviewed.reviewed_version,
            approval_version,
            reviewed_providers: reviewed.providers.clone(),
        })
    }

    /// The human reviewer identity.
    pub fn reviewer(&self) -> &str {
        &self.reviewer
    }

    /// The exact reviewed digest this approval binds.
    pub fn reviewed_digest(&self) -> &str {
        &self.reviewed_digest
    }

    /// The reviewed version bound by this approval.
    pub fn reviewed_version(&self) -> u64 {
        self.reviewed_version
    }

    /// The immutable approval version.
    pub fn approval_version(&self) -> u64 {
        self.approval_version
    }
}

/// The approval ledger: the append-only record of what an explicit
/// human approved. Nothing but `record` writes it, and no amendment
/// exists.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ApprovalLedger {
    approvals: Vec<Approval>,
}

impl ApprovalLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record an explicit approval.
    pub fn record(&mut self, approval: Approval) {
        self.approvals.push(approval);
    }

    /// The number of approvals recorded (append-only; duplicates
    /// count).
    pub fn count(&self) -> usize {
        self.approvals.len()
    }

    /// The approval covering EXACTLY this reviewed digest and version,
    /// if any.
    fn covering(&self, reviewed: &ReviewedAuthority) -> Option<&Approval> {
        self.approvals.iter().find(|approval| {
            approval.reviewed_digest() == reviewed.reviewed_digest()
                && approval.reviewed_version() == reviewed.reviewed_version()
        })
    }

    /// Lock a reviewed authority ONLY if an explicit approval covers
    /// EXACTLY this surface. Denial classification is by EVIDENCE, not
    /// a version heuristic: no approval at all for this surface is
    /// `UnapprovedSurface`; an approval whose reviewed allow-list does
    /// NOT contain one of the locking providers is the named
    /// `ProviderWideningDenied` widening class; any other same-version
    /// mismatch is `ReviewedDiffersFromApproval` (the post-review
    /// mutation case). Related-surface version numbers alone are never
    /// evidence of a review (the fresh-review MEDIUM: a never-reviewed
    /// surface at an unrelated version is unapproved, not "mutated").
    pub fn lock(&self, locking: &ReviewedAuthority) -> Result<LockedAuthority, LockError> {
        let version_peers: Vec<&Approval> = self
            .approvals
            .iter()
            .filter(|existing| existing.reviewed_version() == locking.reviewed_version())
            .collect();
        if let Some(approval) = version_peers
            .iter()
            .copied()
            .find(|existing| existing.reviewed_digest() == locking.reviewed_digest())
        {
            // Defense in depth on the widening boundary: the digest
            // already binds the provider list; the subset check keeps
            // the named denial honest if the binding ever changes.
            if grading_widening(&approval.reviewed_providers, &locking.providers) {
                return Err(LockError::ProviderWideningDenied);
            }
            return Ok(LockedAuthority {
                config: locking.config.clone(),
                manifest: locking.manifest.clone(),
                providers: locking.providers.clone(),
                claims: locking.claims.clone(),
                reviewed_version: locking.reviewed_version,
                approval_version: approval.approval_version(),
                reviewer: approval.reviewer.clone(),
                locked_digest: locking.reviewed_digest.clone(),
            });
        }
        if version_peers.is_empty() {
            return Err(LockError::UnapprovedSurface);
        }
        if version_peers
            .iter()
            .any(|existing| grading_widening(&existing.reviewed_providers, &locking.providers))
        {
            return Err(LockError::ProviderWideningDenied);
        }
        Err(LockError::ReviewedDiffersFromApproval)
    }

    /// The approval that bound a given digest (for audit reporting).
    pub fn approval_for(&self, reviewed: &ReviewedAuthority) -> Option<&Approval> {
        self.covering(reviewed)
    }
}

/// The widening predicate: a locking allow-list that escapes the
/// approved one on ANY provider is a widening.
fn grading_widening(approved: &[String], locking: &[String]) -> bool {
    locking.iter().any(|provider| !approved.contains(provider))
}

/// The locked, approved authority — a fixed immutable record. There
/// are no setters and no mutation path:
/// ```compile_fail
/// use sovereign::lock::{Approval, ApprovalLedger, LockError, ReviewedAuthority};
/// fn amend(ledger: ApprovalLedger, reviewed: ReviewedAuthority) -> Result<sovereign::lock::LockedAuthority, LockError> {
///     let mut approval = Approval::approve("mira", &reviewed, 1)?;
///     approval.reviewer = String::new(); // private field
///     ledger.lock(&reviewed)
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockedAuthority {
    config: Digest,
    manifest: Digest,
    providers: Vec<String>,
    claims: Vec<(String, String)>,
    reviewed_version: u64,
    approval_version: u64,
    reviewer: String,
    locked_digest: String,
}

impl LockedAuthority {
    /// The config digest that was approved.
    pub fn config(&self) -> &Digest {
        &self.config
    }

    /// The approved manifest digest.
    pub fn manifest(&self) -> &Digest {
        &self.manifest
    }

    /// The approved provider allow-list (the boundary).
    pub fn providers(&self) -> &[String] {
        &self.providers
    }

    /// The approved authority claims.
    pub fn claims(&self) -> &[(String, String)] {
        &self.claims
    }

    /// The reviewed version locked.
    pub fn reviewed_version(&self) -> u64 {
        self.reviewed_version
    }

    /// The approval version binding this lock.
    pub fn approval_version(&self) -> u64 {
        self.approval_version
    }

    /// The human reviewer that approved it.
    pub fn reviewer(&self) -> &str {
        &self.reviewer
    }

    /// The locked content digest.
    pub fn locked_digest(&self) -> &str {
        &self.locked_digest
    }

    /// The honest coverage label (INV-014): human approval of the
    /// exact surface; runtime authority NOT granted by this record.
    pub fn coverage(&self) -> &'static str {
        "explicit-human-approval-bound-to-exact-surface-runtime-authority-not-granted-by-this-record"
    }

    /// The audit rows.
    pub fn audit_lines(&self) -> Vec<String> {
        vec![
            format!("status: {APPROVED_LOCKED_STATUS}"),
            format!("config: {}", self.config.digest_string()),
            format!("manifest: {}", self.manifest.digest_string()),
            format!("providers: {} named", self.providers.len()),
            format!("reviewed-version: {}", self.reviewed_version),
            format!("approval-version: {}", self.approval_version),
            format!("reviewer: {}", self.reviewer),
            format!("locked-digest: {}", self.locked_digest),
            format!("coverage: {}", self.coverage()),
        ]
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
