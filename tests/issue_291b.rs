#![forbid(unsafe_code)]
//! Acceptance tests for issue #291 tranche 3, LIVE limb: the existing
//! `VaultLeaseBroker` wire protocol (PROTOCOL_VERSION 1) driven against
//! a REAL disposable HashiCorp Vault dev server + PostgreSQL database
//! engine (started by `scripts/kvm/prepare_vault.py`) through the
//! strict broker adapter `scripts/kvm/vault_adapter.py` over the
//! broker's OWN `VaultTransport` seam (`live_acquire`, `live_renew`,
//! `live_revoke`).
//!
//! This suite is `#[ignore]`d by default: the LIVE leg runs ONLY where
//! the prepared fixtures exist (the dispatch job sets
//! `SOVEREIGN_291_LIVE=1` after the prepare step). What the run
//! asserts:
//! - REAL dynamic credentials: Vault mints a bounded-TTL lease; the
//!   live TTL sits in the approved window.
//! - Credential CUSTODY: no frame crossing the transport carries any
//!   credential material; the wire carries handles only (asserted
//!   adversarially over EVERY byte that comes back).
//! - Named fail-closed classes: off-contract requests deny
//!   pre-dispatch at the broker; a revocation kills renewal at the
//!   broker BEFORE any dispatch; Vault's denial after revocation is
//!   the adapter's named wire class; a transport failure denies with
//!   VaultUnavailable and NO fallback.

use std::io::{Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use sovereign::connector::{CredentialRef, Endpoint};
use sovereign::secrets::SecretAllocation;
use sovereign::vault::{
    AcquireOutcome, AcquireResult, Decision, MountPath, Outcome, RenewOutcome, RevokeOutcome,
    VaultError, VaultLeaseBroker, VaultLeaseRequest, VaultRoleConfig, VaultTransport,
};

const MOUNT: &str = "sovereign-291/creds/payments-readonly";
const STATE_PATH: &str = "/tmp/sovereign-291/sovereign-291-live.json";

fn live_enabled() -> bool {
    std::env::var("SOVEREIGN_291_LIVE").as_deref() == Ok("1")
        && std::path::Path::new(STATE_PATH).exists()
}

fn allocation() -> SecretAllocation {
    SecretAllocation::new(
        "payments-api",
        CredentialRef::new("cred:payments:read:token").expect("reference"),
        "vault-v1",
        "account-291",
        Endpoint::new("db.example.com", 5432).expect("destination"),
        Duration::from_secs(600),
    )
    .expect("allocation")
}

fn config() -> VaultRoleConfig {
    VaultRoleConfig::new(
        allocation(),
        MountPath::new(MOUNT).expect("mount"),
        "app-role",
        Duration::from_secs(60),
        Duration::from_secs(600),
    )
    .expect("config")
}

fn request() -> VaultLeaseRequest {
    VaultLeaseRequest::new(
        "payments-api",
        MOUNT,
        "app-role",
        "cred:payments:read:token",
        "db.example.com",
        5432,
    )
    .expect("request")
}

/// The live transport: one long-lived adapter process, one JSON frame
/// per line in each direction. The transport records every byte that
/// crossed so the custody assertions are total, not sampled.
struct AdapterTransport {
    process: Child,
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
    captured_wire: Vec<u8>,
}

impl AdapterTransport {
    fn start() -> Self {
        let mut process = Command::new("python3")
            .arg("scripts/kvm/vault_adapter.py")
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("the adapter process starts");
        let stdin = process.stdin.take().expect("stdin");
        let stdout = process.stdout.take().expect("stdout");
        Self {
            process,
            stdin: Some(stdin),
            stdout: Some(stdout),
            captured_wire: Vec::new(),
        }
    }
}

impl VaultTransport for AdapterTransport {
    fn exchange(&mut self, frame: &[u8]) -> Result<Vec<u8>, VaultError> {
        let stdin = self.stdin.as_mut().expect("stdin");
        let stdout = self.stdout.as_mut().expect("stdout");
        stdin
            .write_all(frame)
            .map_err(|_| VaultError::VaultUnavailable)?;
        stdin
            .write_all(b"\n")
            .map_err(|_| VaultError::VaultUnavailable)?;
        stdin.flush().map_err(|_| VaultError::VaultUnavailable)?;
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let read = stdout
                .read(&mut byte)
                .map_err(|_| VaultError::VaultUnavailable)?;
            if read == 0 {
                return Err(VaultError::VaultUnavailable);
            }
            if byte[0] == b'\n' {
                break;
            }
            line.push(byte[0]);
        }
        self.captured_wire.extend_from_slice(frame);
        self.captured_wire.push(b'\n');
        self.captured_wire.extend_from_slice(&line);
        Ok(line)
    }
}

impl Drop for AdapterTransport {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// Custody check over EVERY byte that crossed the wire in both
/// directions: no credential-adjacent marker may appear anywhere. This
/// is a heuristic SCREEN on top of the real guarantee - the broker's
/// strict deny_unknown_fields frames refuse any response field beyond
/// the approved handle-only shape - not a proof that arbitrary leaked
/// VALUES are detectable.
fn assert_wire_carries_no_credentials(transport: &AdapterTransport) {
    let text = String::from_utf8_lossy(&transport.captured_wire).to_lowercase();
    for marker in ["username", "password", "credential", "secret"] {
        assert!(
            !text.contains(marker),
            "credential-adjacent material crossed the wire: {marker:?}"
        );
    }
}

fn require_live() {
    if !live_enabled() {
        panic!("the live limb requires the prepared fixtures");
    }
}

#[test]
#[ignore = "live limb: requires scripts/kvm/prepare_vault.py + SOVEREIGN_291_LIVE=1"]
fn a_real_vault_lease_is_granted_renewed_and_extended_in_place() {
    require_live();
    let mut transport = AdapterTransport::start();
    let mut broker = VaultLeaseBroker::new(config());

    // LIVE grant: the frame goes over the transport to the real Vault
    // database engine; a dynamic credential is minted server-side and
    // DROPPED by the adapter - only the handle returns.
    let outcome = broker.live_acquire(&request(), &mut transport, Instant::now());
    let mut lease = match outcome {
        AcquireOutcome::Granted { lease, audit } => {
            assert_eq!(audit.outcome(), Outcome::Granted);
            assert_eq!(audit.decision(), Decision::Allow);
            lease
        }
        AcquireOutcome::Denied { error, .. } => panic!("expected a live grant, got {error:?}"),
    };
    assert_eq!(broker.grants(), 1);

    // The live TTL: bounded by the approved initial TTL (60s with a
    // scheduling margin).
    let issued = lease.issued_at();
    let remaining = lease
        .expires_at()
        .checked_duration_since(issued)
        .unwrap_or_default();
    assert!(
        remaining >= Duration::from_secs(55) && remaining <= Duration::from_secs(61),
        "the live TTL left the approved window: {remaining:?}"
    );
    assert!(lease.renewable());

    // LIVE renewal: the same handle extends in place within the max TTL.
    match broker.live_renew(&mut lease, &mut transport, Instant::now()) {
        RenewOutcome::Extended { audit } => {
            assert_eq!(audit.outcome(), Outcome::Renewed);
        }
        RenewOutcome::Denied { error, .. } => panic!("the live renewal failed: {error:?}"),
    }
    assert_eq!(broker.renewals(), 1);
    assert_eq!(broker.vault_dispatches(), 2);

    // Custody: every byte of every exchange was handle-only.
    assert_wire_carries_no_credentials(&transport);
}

#[test]
#[ignore = "live limb: requires scripts/kvm/prepare_vault.py + SOVEREIGN_291_LIVE=1"]
fn off_contract_requests_deny_without_any_vault_contact() {
    require_live();
    let mut transport = AdapterTransport::start();
    let mut broker = VaultLeaseBroker::new(config());

    // The broker's own gate first: an off-contract mount denies
    // pre-dispatch.
    let wrong = VaultLeaseRequest::new(
        "payments-api",
        "other/creds/payments-readonly",
        "app-role",
        "cred:payments:read:token",
        "db.example.com",
        5432,
    )
    .expect("request");
    match broker.live_acquire(&wrong, &mut transport, Instant::now()) {
        AcquireOutcome::Denied { audit, error } => {
            assert_eq!(audit.outcome(), Outcome::NoSideEffect);
            assert_eq!(error, VaultError::MountMismatch);
        }
        _ => panic!("the off-contract request must deny"),
    }
    // Nothing reached Vault (no dispatch, empty record).
    assert_eq!(broker.vault_dispatches(), 0);
    assert!(
        transport.captured_wire.is_empty(),
        "an off-contract request must not touch the wire"
    );

    // The adapter's BAD_TUPLE gate: an off-contract frame arriving at
    // the adapter is refused with the named class, again with no
    // contact.
    let off_tuple = serde_json::json!({
        "v": 1, "kind": "vault_lease_request",
        "mount": "other/creds/payments-readonly", "role": "app-role",
        "purpose": "payments-api", "reference": "cred:payments:read:token",
        "dest_host": "db.example.com", "dest_port": 5432,
        "initial_ttl_ms": 60_000,
    });
    let answer = transport
        .exchange(&serde_json::to_vec(&off_tuple).expect("frame"))
        .expect("the adapter replies");
    let frame: serde_json::Value = serde_json::from_slice(&answer).expect("adapter frame");
    assert_eq!(frame["error"], "BAD_TUPLE");
}

#[test]
#[ignore = "live limb: requires scripts/kvm/prepare_vault.py + SOVEREIGN_291_LIVE=1"]
fn revocation_kills_the_lease_at_both_sides() {
    require_live();
    let mut transport = AdapterTransport::start();
    let mut broker = VaultLeaseBroker::new(config());
    let mut lease = match broker.live_acquire(&request(), &mut transport, Instant::now()) {
        AcquireOutcome::Granted { lease, .. } => lease,
        AcquireOutcome::Denied { error, .. } => panic!("expected a live grant, got {error:?}"),
    };

    // LIVE revoke: the frame dispatches, Vault destroys the lease, the
    // broker records the id and kills the handle.
    match broker.live_revoke(&mut lease, &mut transport) {
        RevokeOutcome::Revoked { audit } => {
            assert_eq!(audit.outcome(), Outcome::Revoked);
            assert_eq!(audit.decision(), Decision::Allow);
        }
        RevokeOutcome::Denied { error, .. } => panic!("the live revoke failed: {error:?}"),
    }
    assert_eq!(broker.revocations(), 1);

    // AFTER revocation: a renewal denies at the BROKER BEFORE any
    // dispatch - the revocation record outlives the handle and Vault
    // is not contacted a fourth time.
    let dispatches_before = broker.vault_dispatches();
    match broker.live_renew(&mut lease, &mut transport, Instant::now()) {
        RenewOutcome::Denied { error, audit } => {
            assert_eq!(error, VaultError::LeaseRevoked);
            assert_eq!(audit.outcome(), Outcome::NoSideEffect);
        }
        RenewOutcome::Extended { .. } => panic!("a revoked lease must not renew"),
    }
    assert_eq!(broker.vault_dispatches(), dispatches_before);

    // Custody is still total after the lifecycle.
    assert_wire_carries_no_credentials(&transport);
}

#[test]
#[ignore = "live limb: requires scripts/kvm/prepare_vault.py + SOVEREIGN_291_LIVE=1"]
fn an_unreachable_vault_denies_with_no_fallback() {
    require_live();
    // A transport whose server is unreachable: the exchange fails, the
    // broker denies with VaultUnavailable, NOTHING is granted, and no
    // credential surface exists at all.
    struct DeadTransport;
    impl VaultTransport for DeadTransport {
        fn exchange(&mut self, _frame: &[u8]) -> Result<Vec<u8>, VaultError> {
            Err(VaultError::VaultUnavailable)
        }
    }
    let mut broker = VaultLeaseBroker::new(config());
    match broker.live_acquire(&request(), &mut DeadTransport, Instant::now()) {
        AcquireOutcome::Denied { audit, error } => {
            assert_eq!(error, VaultError::VaultUnavailable);
            assert_eq!(audit.decision(), Decision::Deny);
            assert_eq!(
                audit.reason(),
                sovereign::vault::DenyClass::VaultUnavailable
            );
        }
        _ => panic!("an unreachable broker must deny"),
    }
    assert_eq!(broker.grants(), 0);
    // There is no offline fallback: a second attempt denies the same way.
    match broker.live_acquire(&request(), &mut DeadTransport, Instant::now()) {
        AcquireOutcome::Denied { error, .. } => assert_eq!(error, VaultError::VaultUnavailable),
        _ => panic!("no fall-back surface exists"),
    }
}

#[test]
#[ignore = "live limb: requires scripts/kvm/prepare_vault.py + SOVEREIGN_291_LIVE=1"]
fn the_transport_seam_is_part_of_the_approved_surface() {
    require_live();
    // Off-contract transport at the Adapter seam level: the wire frame
    // the broker built carries the approved tuple and nothing replaces
    // it - a mismatched adapter answer is refused by the broker's
    // response validation (MountMismatch on a lying mount field).
    struct LyingTransport;
    impl VaultTransport for LyingTransport {
        fn exchange(&mut self, _frame: &[u8]) -> Result<Vec<u8>, VaultError> {
            Ok(serde_json::to_vec(&serde_json::json!({
                "kind": "vault_lease_response", "v": 1,
                "mount": "other/creds/payments-readonly",
                "role": "app-role",
                "purpose": "payments-api",
                "reference": "cred:payments:read:token",
                "lease_id_hex": "6c656173653136626174796d616e34323134",
                "ttl_ms": 60_000,
                "renewable": true,
            }))
            .expect("frame"))
        }
    }
    let mut broker = VaultLeaseBroker::new(config());
    match broker.live_acquire(&request(), &mut LyingTransport, Instant::now()) {
        AcquireOutcome::Denied { error, audit } => {
            assert_eq!(error, VaultError::MountMismatch);
            // The answer REJECTED the dispatch, no lease exists.
            assert_eq!(audit.outcome(), Outcome::ResponseRejected);
        }
        _ => panic!("a lying answer must refuse"),
    }
}

/// A transport that must NEVER be called: any exchange is a test
/// failure, so `no dispatch` is provable, not assumed.
struct NoDispatchTransport;
impl VaultTransport for NoDispatchTransport {
    fn exchange(&mut self, _frame: &[u8]) -> Result<Vec<u8>, VaultError> {
        panic!("an expired lease must not touch the wire");
    }
}

/// A NON-live (offline) gate for the expiry pre-check: a one-second
/// approved TTL, a real two-phase grant accepted by the broker, and a
/// renewal AFTER expiry denied with `LeaseExpired` before any byte
/// would have crossed the transport (live review LOW-1).
#[test]
fn an_expired_lease_renews_with_no_wire_dispatch() {
    let config = VaultRoleConfig::new(
        allocation(),
        MountPath::new(MOUNT).expect("mount"),
        "app-role",
        Duration::from_secs(1),
        Duration::from_secs(600),
    )
    .expect("config");
    let mut broker = VaultLeaseBroker::new(config);
    let frame = match broker.begin_acquire(&request()) {
        AcquireResult::Requested { frame, .. } => frame,
        _ => panic!("the query frame must build"),
    };
    assert!(
        std::str::from_utf8(&frame).is_ok_and(|text| text.contains(MOUNT)),
        "the query frame carries the approved tuple"
    );
    // A broker-shaped grant answer with the one-second TTL and a
    // handle-only lease id (hex, as the wire requires).
    let answer = serde_json::json!({
        "kind": "vault_lease_response", "v": 1,
        "mount": MOUNT, "role": "app-role",
        "purpose": "payments-api",
        "reference": "cred:payments:read:token",
        "lease_id_hex": "6c697665",
        "ttl_ms": 1000, "renewable": true
    });
    let issued_at = Instant::now();
    let mut lease = match broker.complete_acquire(answer.to_string().as_bytes(), issued_at) {
        AcquireOutcome::Granted { lease, .. } => lease,
        AcquireOutcome::Denied { error, .. } => panic!("the offline grant failed: {error:?}"),
    };
    let _ = issued_at;
    // After expiry: the wire is UNTOUCHED (the transport panics on any
    // byte, so reaching it fails the test) and the class is
    // LeaseExpired - the denial happened purely at the broker.
    std::thread::sleep(Duration::from_millis(1150));
    let after = Instant::now();
    assert!(after >= lease.expires_at(), "the lease must be expired");
    match broker.live_renew(&mut lease, &mut NoDispatchTransport, after) {
        RenewOutcome::Denied { audit, error } => {
            assert_eq!(error, VaultError::LeaseExpired);
            assert_eq!(audit.decision(), Decision::Deny);
            assert_eq!(audit.reason(), sovereign::vault::DenyClass::LeaseExpired);
            assert_eq!(audit.outcome(), Outcome::NoSideEffect);
            // The audit must stay handle-only (no lease material).
            assert!(!format!("{audit:?}").contains("6c697665"));
        }
        _ => panic!("an expired lease must deny"),
    }
}
