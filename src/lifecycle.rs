#![forbid(unsafe_code)]
//! Scoped lifecycle state: status, logs and destroy for instances
//! (INV-001/005/014/015).
//!
//! Operators need lifecycle visibility and cleanup without
//! cross-workload access or credential disclosure through logs.
//!
//! - **Scoped queries.** Every operator command names its requester; a
//!   requester that is not the record's own workload lands in the same
//!   `UnknownInstance` class as a missing id, so cross-tenant
//!   identifier confusion can leak neither existence nor content.
//! - **Redacted logs.** Storage accepts bounded raw lines; rendering
//!   strips ANSI escapes and every control byte and replaces each
//!   registered credential reference with a redaction marker — log
//!   output can neither inject terminal control sequences nor echo a
//!   secret.
//! - **Exact destroy.** A destroy targets one (workload, instance)
//!   pair; an already-destroyed target refuses (`StaleDestroyTarget`)
//!   rather than idempotently re-entering, so a stale destroy can never
//!   re-scope to a newer generation. The terminal state stays visible
//!   in status — an honest record, not a boolean (INV-014).
//!
//! INV-015: nothing references any provider.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

pub const MAX_INSTANCE_LOG_LINES: usize = 64;
pub const MAX_LOG_LINE_BYTES: usize = 512;
pub const MAX_CREDENTIAL_REFS: usize = 8;
/// The redaction marker that replaces every credential reference at
/// render time.
pub const REDACTED: &str = "[redacted]";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LifecycleError {
    /// The (requester, workload, instance) triple names nothing this
    /// operator's scope can see.
    UnknownInstance,
    /// The destroy target is already terminal.
    StaleDestroyTarget,
    /// The log surface is unusable (unbounded or control-carrying).
    MalformedLog,
    /// The lifecycle surface itself is malformed.
    Malformed,
}

impl fmt::Display for LifecycleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownInstance => write!(
                f,
                "no instance in this operator's scope carries that identity"
            ),
            Self::StaleDestroyTarget => {
                write!(f, "the destroy target is already destroyed")
            }
            Self::MalformedLog => {
                write!(f, "a log surface is unusable (bound or control bytes)")
            }
            Self::Malformed => write!(f, "the lifecycle surface is malformed"),
        }
    }
}

impl Error for LifecycleError {}

fn printable_bounded(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

/// A credential reference must be a URI-scheme reference (provider-
/// neutral, INV-015): a bare string cannot ride the redaction-aware
/// channel, and a literal credential value has no surface here.
fn is_reference(value: &str) -> bool {
    let Some(scheme_end) = value.find("://") else {
        return false;
    };
    let scheme = &value[..scheme_end];
    !scheme.is_empty()
        && scheme
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && value.len() - scheme_end > 3
}

/// One deployed instance's lifecycle card.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstanceCard {
    /// The generation of the record within its workload's lineage.
    pub generation: u64,
    state: InstanceState,
    credential_refs: Vec<String>,
}

impl InstanceCard {
    /// Workload-internal generation.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The lifecycle state: Running or Destroyed — an honest record,
    /// never a boolean.
    pub fn state(&self) -> &InstanceState {
        &self.state
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstanceState {
    Running,
    Destroyed,
}

impl fmt::Display for InstanceState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Running => write!(f, "Running"),
            Self::Destroyed => write!(f, "Destroyed"),
        }
    }
}

/// The scoped lifecycle registry.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Lifecycle {
    // Key: (workload, instance id). The workload is part of the key:
    // an instance identity across workloads conflicts by construction.
    instances: BTreeMap<(String, u64), InstanceCard>,
    // Raw log lines per (workload, instance id).
    logs: BTreeMap<(String, u64), Vec<String>>,
    next_instance: u64,
    next_generation: BTreeMap<String, u64>,
}

impl Lifecycle {
    pub fn new() -> Self {
        Self::default()
    }

    /// Spawn an instance record for a workload: the card carries the
    /// workload's next generation and the credential references the
    /// record must never echo.
    pub fn spawn(
        &mut self,
        workload: &str,
        credential_refs: &[String],
    ) -> Result<(String, u64), LifecycleError> {
        if !printable_bounded(workload) {
            return Err(LifecycleError::Malformed);
        }
        if credential_refs.len() > MAX_CREDENTIAL_REFS {
            return Err(LifecycleError::Malformed);
        }
        for reference in credential_refs {
            if !is_reference(reference) || !printable_bounded(reference) {
                return Err(LifecycleError::Malformed);
            }
        }
        let instance = self.next_instance;
        self.next_instance += 1;
        let generation = self.next_generation.entry(workload.to_owned()).or_default();
        *generation += 1;
        let generation = *generation;
        let card = InstanceCard {
            generation,
            state: InstanceState::Running,
            credential_refs: credential_refs.to_vec(),
        };
        let key = (workload.to_owned(), instance);
        self.instances.insert(key.clone(), card);
        Ok(key)
    }

    /// The scoped lookup: the requester must BE the workload — anything
    /// else lands in the same unknown class as a missing id.
    fn lookup(
        &self,
        requester: &str,
        workload: &str,
        instance: u64,
    ) -> Result<&InstanceCard, LifecycleError> {
        if requester != workload {
            return Err(LifecycleError::UnknownInstance);
        }
        self.instances
            .get(&(workload.to_owned(), instance))
            .ok_or(LifecycleError::UnknownInstance)
    }

    /// Status for one exact instance: the operator sees the card with
    /// its generation and terminal state. Credential references never
    /// appear in the row.
    pub fn status(
        &self,
        requester: &str,
        workload: &str,
        instance: u64,
    ) -> Result<(u64, &InstanceState), LifecycleError> {
        let card = self.lookup(requester, workload, instance)?;
        Ok((card.generation, &card.state))
    }

    /// Record raw log lines for an instance. Store-time bound: line
    /// count, byte length, and NO control bytes in the raw material —
    /// control bytes deny here, so terminal-escape injection cannot
    /// even sleep in storage.
    pub fn record_logs(
        &mut self,
        requester: &str,
        workload: &str,
        instance: u64,
        lines: &[String],
    ) -> Result<(), LifecycleError> {
        if requester != workload {
            return Err(LifecycleError::UnknownInstance);
        }
        if !self
            .instances
            .contains_key(&(workload.to_owned(), instance))
        {
            return Err(LifecycleError::UnknownInstance);
        }
        // The cumulative cap applies from the FIRST call: a single
        // oversized batch on a fresh instance is exactly the unbounded-
        // storage shape the cap exists for.
        let existing_count = self
            .logs
            .get(&(workload.to_owned(), instance))
            .map_or(0, Vec::len);
        if existing_count + lines.len() > MAX_INSTANCE_LOG_LINES {
            return Err(LifecycleError::MalformedLog);
        }
        for line in lines {
            if line.is_empty()
                || line.len() > MAX_LOG_LINE_BYTES
                // The redaction marker is RESERVED: a stored line
                // cannot carry it, so a fabricated redaction cannot
                // enter the audit trail.
                || line.contains(REDACTED)
                || line.bytes().any(|byte| !(0x20..=0x7e).contains(&byte))
            {
                return Err(LifecycleError::MalformedLog);
            }
        }
        self.logs
            .entry((workload.to_owned(), instance))
            .or_default()
            .extend(lines.iter().cloned());
        Ok(())
    }

    /// Redacted logs for one instance: control bytes are already
    /// refused at store time, and the render strips any ANSI escape or
    /// control-byte shape that could appear (defense in depth) plus
    /// every registered credential reference.
    pub fn logs(
        &self,
        requester: &str,
        workload: &str,
        instance: u64,
    ) -> Result<Vec<String>, LifecycleError> {
        self.lookup(requester, workload, instance)?;
        let raw = self
            .logs
            .get(&(workload.to_owned(), instance))
            .cloned()
            .unwrap_or_default();
        let card = self
            .instances
            .get(&(workload.to_owned(), instance))
            .expect("checked above");
        Ok(raw
            .iter()
            .map(|line| {
                // Strip anything that is not printable ASCII (defense
                // in depth): this covers chars below 0x20, DEL (0x7F)
                // and the C1 range — not just chars below 0x20 — so the
                // second layer is genuinely complete if storage ever
                // loosens.
                let stripped: String = line
                    .chars()
                    .map(|character| {
                        if character.is_ascii_graphic() || character == ' ' {
                            character
                        } else {
                            '?'
                        }
                    })
                    .collect();
                let mut rendered = stripped;
                // Longest reference first: a ref that is a strict
                // prefix of another must not garble it (blind in-order
                // replacement would disclose the longer ref's
                // distinguishing suffix as "[redacted]/x").
                let mut refs: Vec<&str> = card.credential_refs.iter().map(String::as_str).collect();
                refs.sort_by_key(|reference| std::cmp::Reverse(reference.len()));
                for reference in refs {
                    rendered = rendered.replace(reference, REDACTED);
                }
                rendered
            })
            .collect())
    }

    /// Destroy EXACTLY the selected deployment. A stale target (already
    /// destroyed) refuses — a stale destroy can never re-scope to a
    /// newer generation. The card stays status-visible as Destroyed; a
    /// destroyed instance's stored logs remain scoped-readable.
    pub fn destroy(
        &mut self,
        requester: &str,
        workload: &str,
        instance: u64,
    ) -> Result<u64, LifecycleError> {
        if requester != workload {
            return Err(LifecycleError::UnknownInstance);
        }
        let key = (workload.to_owned(), instance);
        let card = self
            .instances
            .get_mut(&key)
            .ok_or(LifecycleError::UnknownInstance)?;
        if card.state == InstanceState::Destroyed {
            return Err(LifecycleError::StaleDestroyTarget);
        }
        card.state = InstanceState::Destroyed;
        Ok(card.generation)
    }

    /// The count of live (Running) instances this registry carries.
    pub fn live_count(&self) -> usize {
        self.instances
            .values()
            .filter(|card| card.state == InstanceState::Running)
            .count()
    }

    /// The count of records (live and destroyed) audit-visible.
    pub fn record_count(&self) -> usize {
        self.instances.len()
    }
}
