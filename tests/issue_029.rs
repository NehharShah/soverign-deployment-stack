#![forbid(unsafe_code)]
//! Acceptance tests for issue #29: scoped Vault credential leases — a
//! host-side temporary lease fixture with an exact mount/role/purpose
//! approval, fail-closed renewal/revocation, and mount/role/path or outage
//! refusals before and after any Vault dispatch. No credential or lease
//! material is ever handed to the guest, logged or audited.

use sovereign::connector::{CredentialRef, Endpoint};
use sovereign::secrets::SecretAllocation;
use sovereign::vault::{
    AcquireOutcome, AcquireResult, Decision, DenyClass, MountPath, Outcome, RenewOutcome,
    RevokeOutcome, VaultError, VaultLeaseBroker, VaultLeaseRequest, VaultRoleConfig,
};
use std::time::{Duration, Instant};

const LEASE_ID_BYTES: &[u8] = b"lease-id-canary-3f9c2a7d1b5e8046";

fn now() -> Instant {
    Instant::now()
}

fn allocation() -> SecretAllocation {
    SecretAllocation::new(
        "payments-api",
        CredentialRef::new("cred:payments:read:token").expect("reference"),
        "vault-v1",
        "account-a",
        Endpoint::new("db.example.com", 5432).expect("destination"),
        Duration::from_secs(600),
    )
    .expect("allocation")
}

fn mount() -> MountPath {
    MountPath::new("database/creds/payments-readonly").expect("mount")
}

fn config() -> VaultRoleConfig {
    VaultRoleConfig::new(
        allocation(),
        mount(),
        "app-role",
        Duration::from_secs(60),
        Duration::from_secs(600),
    )
    .expect("config")
}

fn broker() -> VaultLeaseBroker {
    VaultLeaseBroker::new(config())
}

fn request() -> VaultLeaseRequest {
    VaultLeaseRequest::new(
        "payments-api",
        "database/creds/payments-readonly",
        "app-role",
        "cred:payments:read:token",
        "db.example.com",
        5432,
    )
    .expect("request")
}

fn lease_id_hex() -> String {
    let mut out = String::new();
    for b in LEASE_ID_BYTES {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn response_value(ttl_ms: u64, renewable: bool) -> serde_json::Value {
    serde_json::json!({
        "kind": "vault_lease_response",
        "v": 1,
        "mount": "database/creds/payments-readonly",
        "role": "app-role",
        "purpose": "payments-api",
        "reference": "cred:payments:read:token",
        "lease_id_hex": lease_id_hex(),
        "ttl_ms": ttl_ms,
        "renewable": renewable,
    })
}

fn renew_value(ttl_ms: u64, renewable: bool) -> serde_json::Value {
    serde_json::json!({
        "kind": "vault_lease_renew_response",
        "v": 1,
        "mount": "database/creds/payments-readonly",
        "role": "app-role",
        "lease_id_hex": lease_id_hex(),
        "ttl_ms": ttl_ms,
        "renewable": renewable,
    })
}

fn error_value(error: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "vault_lease_error",
        "v": 1,
        "mount": "database/creds/payments-readonly",
        "role": "app-role",
        "error": error,
    })
}

fn revoke_value() -> serde_json::Value {
    serde_json::json!({
        "kind": "vault_lease_revoke_response",
        "v": 1,
        "mount": "database/creds/payments-readonly",
        "role": "app-role",
        "lease_id_hex": lease_id_hex(),
    })
}

fn encode(value: &serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(value).expect("frame serializes")
}

/// Grant a lease through the two-phase acquire with a well-formed response.
fn grant_lease(
    broker: &mut VaultLeaseBroker,
    ttl_ms: u64,
    renewable: bool,
) -> sovereign::vault::VaultLease {
    let start = now();
    match broker.begin_acquire(&request()) {
        AcquireResult::Requested { frame, .. } => {
            assert!(!frame.is_empty());
            match broker.complete_acquire(&encode(&response_value(ttl_ms, renewable)), start) {
                AcquireOutcome::Granted { lease, audit } => {
                    assert_eq!(audit.outcome(), Outcome::Granted);
                    assert_eq!(audit.decision(), Decision::Allow);
                    lease
                }
                AcquireOutcome::Denied { error, .. } => {
                    panic!("expected grant, got {error:?}")
                }
            }
        }
        AcquireResult::Denied { error, .. } => panic!("expected dispatch, got {error:?}"),
    }
}

fn minted_lease(broker: &mut VaultLeaseBroker) -> sovereign::vault::VaultLease {
    grant_lease(broker, 60_000, true)
}

// ---------------------------------------------------------------------------
// Configuration — fail closed on unapproved shape.
// ---------------------------------------------------------------------------

#[test]
fn reject_config_errors() {
    let invalid = VaultRoleConfig::new(
        allocation(),
        mount(),
        "-bad-role",
        Duration::from_secs(60),
        Duration::from_secs(600),
    );
    assert_eq!(
        invalid.unwrap_err(),
        VaultError::InvalidConfig {
            reason: "role must be a validated scope token"
        }
    );
    let zero_initial = VaultRoleConfig::new(
        allocation(),
        mount(),
        "app-role",
        Duration::from_secs(0),
        Duration::from_secs(600),
    );
    assert_eq!(
        zero_initial.unwrap_err(),
        VaultError::InvalidConfig {
            reason: "initial_ttl must be in 1s..=1h"
        }
    );
    let over_initial = VaultRoleConfig::new(
        allocation(),
        mount(),
        "app-role",
        Duration::from_secs(3_601),
        Duration::from_secs(3_601),
    );
    assert_eq!(
        over_initial.unwrap_err(),
        VaultError::InvalidConfig {
            reason: "initial_ttl must be in 1s..=1h"
        }
    );
    let shrinking_max = VaultRoleConfig::new(
        allocation(),
        mount(),
        "app-role",
        Duration::from_secs(600),
        Duration::from_secs(599),
    );
    assert_eq!(
        shrinking_max.unwrap_err(),
        VaultError::InvalidConfig {
            reason: "max_ttl must be in initial_ttl..=24h"
        }
    );
    let over_max = VaultRoleConfig::new(
        allocation(),
        mount(),
        "app-role",
        Duration::from_secs(600),
        Duration::from_secs(86_401),
    );
    assert_eq!(
        over_max.unwrap_err(),
        VaultError::InvalidConfig {
            reason: "max_ttl must be in initial_ttl..=24h"
        }
    );
}

#[test]
fn reject_invalid_mount_paths() {
    for bad in [
        "",
        "/leading",
        "trailing/",
        "double//slash",
        "dot..segment",
        "empty//",
        "-start",
        "spaces in",
        "a/a/a/a/a/a/a/a/a", // 9 segments — one over the segment cap
    ] {
        assert!(
            MountPath::new(bad).is_err(),
            "mount {bad:?} must be rejected"
        );
    }
    assert!(mount().as_str().contains('/'));
    assert!(MountPath::new("seg").is_ok());
}

// ---------------------------------------------------------------------------
// Happy path: scoped role/lease, exact frames, redacted audit.
// ---------------------------------------------------------------------------

#[test]
fn happy_acquire_renew_revoke() {
    let mut broker = broker();
    let mut lease = minted_lease(&mut broker);
    assert_eq!(broker.grants(), 1);
    assert_eq!(broker.renewals(), 0);
    assert_eq!(broker.vault_dispatches(), 1);
    assert!(lease.renewable());

    // Redacted debug: no lease bytes.
    let debug = format!("{lease:?}");
    assert!(!debug.contains("lease-id"));
    assert!(!debug.contains("3f9c2a7d"));

    // Renew well within budget: the expiry extends in place, bounded by
    // issued_at + max_ttl.
    let at = now();
    match broker.renew(&mut lease, &encode(&renew_value(60_000, true)), at) {
        RenewOutcome::Extended { audit } => {
            assert_eq!(audit.outcome(), Outcome::Renewed);
            assert_eq!(audit.decision(), Decision::Allow);
        }
        RenewOutcome::Denied { error, .. } => panic!("expected renewal, got {error:?}"),
    }
    assert_eq!(broker.renewals(), 1);
    assert_eq!(broker.vault_dispatches(), 2);

    // Revoke: the revoke frame is dispatched once, the answer validated and
    // the id recorded; the handle is dead afterwards.
    match broker.revoke(&mut lease, &encode(&revoke_value())) {
        RevokeOutcome::Revoked { audit } => {
            assert_eq!(audit.outcome(), Outcome::Revoked);
            assert_eq!(audit.decision(), Decision::Allow);
        }
        RevokeOutcome::Denied { error, .. } => panic!("expected revoke, got {error:?}"),
    }
    assert_eq!(broker.revocations(), 1);
    assert_eq!(broker.vault_dispatches(), 3);
    assert!(!lease.renewable());
    // Any further lifecycle dispatch for this lease denies pre-dispatch.
    match broker.renew(&mut lease, &encode(&renew_value(60_000, true)), now()) {
        RenewOutcome::Denied { error, audit } => {
            assert_eq!(error, VaultError::LeaseRevoked);
            assert_eq!(audit.outcome(), Outcome::NoSideEffect);
        }
        RenewOutcome::Extended { .. } => panic!("a revoked lease must not renew"),
    }
    assert_eq!(broker.vault_dispatches(), 3);
}

#[test]
fn audit_summary_is_redacted() {
    let mut broker = broker();
    let bad = VaultLeaseRequest::new(
        "payments-api",
        "database/creds/other",
        "app-role",
        "cred:payments:read:token",
        "db.example.com",
        5432,
    )
    .unwrap();
    let audit = match broker.begin_acquire(&bad) {
        AcquireResult::Denied { audit, .. } => audit,
        AcquireResult::Requested { .. } => panic!("expected refusal"),
    };
    let summary = audit.redacted_summary();
    assert!(summary.contains("mount=database/creds/payments-readonly"));
    assert!(summary.contains("role=app-role"));
    assert!(summary.contains("destination=db.example.com:5432"));
    assert!(!summary.contains("lease"));
    assert!(!summary.contains("cred:payments"));
}

// ---------------------------------------------------------------------------
// Exact match: the guest can never select mount, role, purpose, reference or
// destination — denied with no frame and no effect.
// ---------------------------------------------------------------------------

#[test]
fn guest_mismatches_denied_before_dispatch() {
    for (name, expected, request) in [
        (
            "mount",
            DenyClass::MountMismatch,
            VaultLeaseRequest::new(
                "payments-api",
                "database/creds/other",
                "app-role",
                "cred:payments:read:token",
                "db.example.com",
                5432,
            ),
        ),
        (
            "role",
            DenyClass::RoleMismatch,
            VaultLeaseRequest::new(
                "payments-api",
                "database/creds/payments-readonly",
                "other-role",
                "cred:payments:read:token",
                "db.example.com",
                5432,
            ),
        ),
        (
            "purpose",
            DenyClass::PurposeMismatch,
            VaultLeaseRequest::new(
                "other-purpose",
                "database/creds/payments-readonly",
                "app-role",
                "cred:payments:read:token",
                "db.example.com",
                5432,
            ),
        ),
        (
            "reference",
            DenyClass::ReferenceMismatch,
            VaultLeaseRequest::new(
                "payments-api",
                "database/creds/payments-readonly",
                "app-role",
                "cred:other:token",
                "db.example.com",
                5432,
            ),
        ),
        (
            "destination-port",
            DenyClass::DestinationMismatch,
            VaultLeaseRequest::new(
                "payments-api",
                "database/creds/payments-readonly",
                "app-role",
                "cred:payments:read:token",
                "db.example.com",
                5433,
            ),
        ),
        (
            "destination-host",
            DenyClass::DestinationMismatch,
            VaultLeaseRequest::new(
                "payments-api",
                "database/creds/payments-readonly",
                "app-role",
                "cred:payments:read:token",
                "other.example.com",
                5432,
            ),
        ),
    ] {
        let mut broker = broker();
        let request = request.expect("well-formed request");
        match broker.begin_acquire(&request) {
            AcquireResult::Denied { audit, error } => {
                assert_eq!(
                    audit.outcome(),
                    Outcome::NoSideEffect,
                    "{name} refusal must precede dispatch"
                );
                assert_eq!(audit.decision(), Decision::Deny);
                assert_eq!(
                    error.denial_class(),
                    expected,
                    "{name} must name its exact class"
                );
            }
            AcquireResult::Requested { .. } => panic!("expected refusal for {name}"),
        }
        assert_eq!(broker.vault_dispatches(), 0);
        assert_eq!(broker.grants(), 0);
    }
}

#[test]
fn structurally_invalid_guest_request_denied() {
    let empty = VaultLeaseRequest::new("", "m", "r", "x", "db.example.com", 5432);
    assert_eq!(empty.unwrap_err(), VaultError::InvalidRequest);
    let oversized = VaultLeaseRequest::new("p".repeat(129), "m", "r", "x", "db.example.com", 5432);
    assert_eq!(oversized.unwrap_err(), VaultError::InvalidRequest);
}

// ---------------------------------------------------------------------------
// Vault response refusals — strict frames, exact scope, bounded ttl.
// ---------------------------------------------------------------------------

fn refused_acquire(mut broker: VaultLeaseBroker, frame: &[u8], expected: DenyClass) {
    let start = now();
    match broker.begin_acquire(&request()) {
        AcquireResult::Requested { .. } => {}
        AcquireResult::Denied { error, .. } => panic!("expected dispatch, got {error:?}"),
    }
    match broker.complete_acquire(frame, start) {
        AcquireOutcome::Granted { .. } => panic!("expected refusal for class {expected:?}"),
        AcquireOutcome::Denied { audit, error } => {
            assert_eq!(error.denial_class(), expected);
            assert_eq!(audit.decision(), Decision::Deny);
            // A dispatch happened; the audit must never claim otherwise.
            assert_eq!(audit.outcome(), Outcome::ResponseRejected);
        }
    }
    // No grant was recorded for the refused response.
    assert_eq!(broker.grants(), 0);
}

#[test]
fn malformed_and_versioned_responses_denied() {
    refused_acquire(broker(), b"", DenyClass::MalformedFrame);
    refused_acquire(broker(), b"{not json", DenyClass::MalformedFrame);
    refused_acquire(broker(), b"[]", DenyClass::MalformedFrame);
    let wrong_version = {
        let mut v = response_value(60_000, true);
        v["v"] = serde_json::json!(2);
        encode(&v)
    };
    refused_acquire(broker(), &wrong_version, DenyClass::UnsupportedVersion);
    let wrong_kind = {
        let mut v = response_value(60_000, true);
        v["kind"] = serde_json::json!("vault_lease_renew_response");
        encode(&v)
    };
    refused_acquire(broker(), &wrong_kind, DenyClass::MalformedFrame);
    let unknown_field = {
        let mut v = response_value(60_000, true);
        v["surprise"] = serde_json::json!(1);
        encode(&v)
    };
    refused_acquire(broker(), &unknown_field, DenyClass::MalformedFrame);
}

#[test]
fn response_scope_mismatches_denied() {
    for mount in [true, false] {
        let mut v = response_value(60_000, true);
        if mount {
            v["mount"] = serde_json::json!("database/creds/other");
        } else {
            v["role"] = serde_json::json!("other-role");
        }
        refused_acquire(
            broker(),
            &encode(&v),
            if mount {
                DenyClass::MountMismatch
            } else {
                DenyClass::RoleMismatch
            },
        );
    }
    {
        let mut v = response_value(60_000, true);
        v["purpose"] = serde_json::json!("other");
        refused_acquire(broker(), &encode(&v), DenyClass::PurposeMismatch);
    }
    {
        let mut v = response_value(60_000, true);
        v["reference"] = serde_json::json!("cred:other");
        refused_acquire(broker(), &encode(&v), DenyClass::ReferenceMismatch);
    }
}

#[test]
fn lease_id_shape_denied() {
    for bad_hex in ["", "zz", "abc"] {
        let mut v = response_value(60_000, true);
        v["lease_id_hex"] = serde_json::json!(bad_hex);
        refused_acquire(broker(), &encode(&v), DenyClass::MalformedHex);
    }
    // Decodes to 150 bytes — above the lease-id bound.
    let oversized = {
        let mut v = response_value(60_000, true);
        v["lease_id_hex"] = serde_json::json!("f".repeat(300));
        encode(&v)
    };
    refused_acquire(broker(), &oversized, DenyClass::OversizedBytes);
}

#[test]
fn unbounded_ttl_denied() {
    // A ttl above the approved max must never be adopted: no broad fallback.
    refused_acquire(
        broker(),
        &encode(&response_value(600_001, true)),
        DenyClass::UnboundedTtl,
    );
    // Zero ttl is never valid.
    refused_acquire(
        broker(),
        &encode(&response_value(0, true)),
        DenyClass::ZeroTtl,
    );
    // Exactly the max ttl is honored; expiry honours it.
    let mut broker = broker();
    let start = now();
    match broker.begin_acquire(&request()) {
        AcquireResult::Requested { .. } => {}
        AcquireResult::Denied { error, .. } => panic!("expected dispatch, got {error:?}"),
    }
    match broker.complete_acquire(&encode(&response_value(600_000, true)), start) {
        AcquireOutcome::Granted { lease, .. } => {
            assert!(lease.expires_at() > start);
        }
        AcquireOutcome::Denied { error, .. } => panic!("expected boundary ttl to pass: {error:?}"),
    }
}

// ---------------------------------------------------------------------------
// Vault outage and authority failures — fail closed, no fallback, no poison.
// ---------------------------------------------------------------------------

#[test]
fn vault_outage_fails_closed_without_fallback() {
    let mut broker = broker();
    let start = now();
    match broker.begin_acquire(&request()) {
        AcquireResult::Requested { .. } => {}
        AcquireResult::Denied { error, .. } => panic!("expected dispatch, got {error:?}"),
    }
    match broker.complete_acquire(&encode(&error_value("unavailable")), start) {
        AcquireOutcome::Denied { audit, error } => {
            assert_eq!(error, VaultError::VaultUnavailable);
            assert_eq!(audit.decision(), Decision::Deny);
            assert_eq!(audit.outcome(), Outcome::ResponseRejected);
        }
        AcquireOutcome::Granted { .. } => panic!("outage must not grant"),
    }
    // Nothing was granted, nothing is cached: counters unchanged and no
    // substitute credential exists to hand out.
    assert_eq!(broker.grants(), 0);
    assert_eq!(broker.renewals(), 0);

    // No poisoning: a valid acquire still succeeds afterwards.
    let ok_start = now();
    match broker.begin_acquire(&request()) {
        AcquireResult::Requested { .. } => {}
        AcquireResult::Denied { error, .. } => panic!("expected dispatch, got {error:?}"),
    }
    match broker.complete_acquire(&encode(&response_value(60_000, true)), ok_start) {
        AcquireOutcome::Granted { .. } => {}
        AcquireOutcome::Denied { error, .. } => panic!("expected recovery grant, got {error:?}"),
    }
    assert_eq!(broker.grants(), 1);
}

#[test]
fn vault_denied_and_notfound_map_to_named_classes() {
    for (error, expected) in [
        ("denied", VaultError::VaultDenied),
        ("not_found", VaultError::VaultPathNotFound),
        ("unknown-error-class", VaultError::MalformedFrame),
    ] {
        let mut broker = broker();
        let start = now();
        match broker.begin_acquire(&request()) {
            AcquireResult::Requested { .. } => {}
            AcquireResult::Denied { error, .. } => panic!("expected dispatch, got {error:?}"),
        }
        match broker.complete_acquire(&encode(&error_value(error)), start) {
            AcquireOutcome::Denied { audit, error: got } => {
                assert_eq!(got, expected);
                assert_eq!(audit.outcome(), Outcome::ResponseRejected);
            }
            AcquireOutcome::Granted { .. } => panic!("must not grant"),
        }
        assert_eq!(broker.grants(), 0);
    }
    // Strict error frames carry only the named classes; an unknown error
    // string is malformed, not a new authority.
}

// ---------------------------------------------------------------------------
// Renewal — bounded, fail-closed lifecycle.
// ---------------------------------------------------------------------------

#[test]
fn renewal_bounded_by_max_ttl() {
    let mut broker = broker();
    let mut lease = minted_lease(&mut broker);
    // Renew to the aggregate cap: issued_at + max_ttl.
    let at = now();
    // 59_999 s ≫ max_ttl 600 s → refused.
    match broker.renew(&mut lease, &encode(&renew_value(59_999_000, true)), at) {
        RenewOutcome::Denied { audit, error } => {
            assert_eq!(error, VaultError::UnboundedTtl);
            assert_eq!(audit.outcome(), Outcome::ResponseRejected);
        }
        RenewOutcome::Extended { .. } => panic!("expected ttl refusal"),
    }
    // Within budget: exactly the remaining max extension is honored.
    let issued_at = lease.issued_at();
    let max_exp = issued_at + Duration::from_secs(600);
    // now() is after issued_at; ask for slightly less than the remaining
    // budget so the boundary stays under the aggregate cap.
    let remaining = max_exp.saturating_duration_since(at);
    let within = remaining.saturating_sub(Duration::from_millis(1));
    assert!(within > Duration::ZERO);
    match broker.renew(
        &mut lease,
        &encode(&renew_value(within.as_millis() as u64, true)),
        at,
    ) {
        RenewOutcome::Extended { audit } => {
            assert_eq!(audit.outcome(), Outcome::Renewed);
        }
        RenewOutcome::Denied { error, .. } => panic!("expected in-budget renewal, got {error:?}"),
    }
    assert!(lease.expires_at() <= max_exp);
    let asserted = broker.renewals();
    assert_eq!(asserted, 1);
}

#[test]
fn non_renewable_lease_refuses_renewal() {
    let mut broker = broker();
    let mut lease = grant_lease(&mut broker, 60_000, false);
    match broker.renew(&mut lease, &encode(&renew_value(60_000, true)), now()) {
        RenewOutcome::Denied { error, audit } => {
            assert_eq!(error, VaultError::NotRenewable);
            assert_eq!(audit.outcome(), Outcome::NoSideEffect);
        }
        RenewOutcome::Extended { .. } => panic!("a non-renewable lease must refuse"),
    }
    assert_eq!(broker.renewals(), 0);
    assert_eq!(broker.vault_dispatches(), 1);
}

#[test]
fn expired_lease_refuses_renewal_without_dispatch() {
    let mut broker = broker();
    let mut lease = minted_lease(&mut broker);
    let expiry = lease.expires_at();
    // Exactly at expiry the lease is already expired: no frame, no effect.
    match broker.renew(&mut lease, &encode(&renew_value(60_000, true)), expiry) {
        RenewOutcome::Denied { error, audit } => {
            assert_eq!(error, VaultError::LeaseExpired);
            assert_eq!(audit.outcome(), Outcome::NoSideEffect);
        }
        RenewOutcome::Extended { .. } => panic!("expired lease must refuse"),
    }
    assert_eq!(broker.renewals(), 0);
    assert_eq!(broker.vault_dispatches(), 1);
    // The lease object is untouched by the refusal.
    assert_eq!(lease.expires_at(), expiry);
}

#[test]
fn renewal_response_scope_and_ttl_denied() {
    let mut broker = broker();
    let mut lease = minted_lease(&mut broker);
    // Wrong mount in the renewal response.
    let wrong_mount = {
        let mut v = renew_value(60_000, true);
        v["mount"] = serde_json::json!("database/creds/other");
        encode(&v)
    };
    match broker.renew(&mut lease, &wrong_mount, now()) {
        RenewOutcome::Denied { error, .. } => {
            assert_eq!(error, VaultError::MountMismatch);
        }
        RenewOutcome::Extended { .. } => panic!("expected mount refusal"),
    }
    // A different lease id in the response is a mismatch, never an adoption.
    let wrong_id = {
        let mut v = renew_value(60_000, true);
        v["lease_id_hex"] = serde_json::json!("00".repeat(8));
        encode(&v)
    };
    match broker.renew(&mut lease, &wrong_id, now()) {
        RenewOutcome::Denied { error, .. } => {
            assert_eq!(error, VaultError::ReferenceMismatch);
        }
        RenewOutcome::Extended { .. } => panic!("expected lease-id refusal"),
    }
    // Vault outage at renewal maps to a named class; the lease is untouched.
    let unchanged = lease.expires_at();
    match broker.renew(&mut lease, &encode(&error_value("unavailable")), now()) {
        RenewOutcome::Denied { error, audit } => {
            assert_eq!(error, VaultError::VaultUnavailable);
            assert_eq!(audit.outcome(), Outcome::ResponseRejected);
        }
        RenewOutcome::Extended { .. } => panic!("outage must not renew"),
    }
    assert_eq!(lease.expires_at(), unchanged);
    assert_eq!(broker.renewals(), 0);
}

#[test]
fn renewal_error_frames_and_role_mismatch_denied() {
    let mut broker = broker();
    let mut lease = minted_lease(&mut broker);
    // Role mismatch on the renewal response.
    let wrong_role = {
        let mut v = renew_value(60_000, true);
        v["role"] = serde_json::json!("other-role");
        encode(&v)
    };
    match broker.renew(&mut lease, &wrong_role, now()) {
        RenewOutcome::Denied { error, .. } => {
            assert_eq!(error, VaultError::RoleMismatch);
        }
        RenewOutcome::Extended { .. } => panic!("expected role refusal"),
    }
    // Renew-side Vault authority failures and unknown classes map strictly.
    for (error_str, expected) in [
        ("not_found", VaultError::VaultPathNotFound),
        ("denied", VaultError::VaultDenied),
        ("surprise", VaultError::MalformedFrame),
    ] {
        match broker.renew(&mut lease, &encode(&error_value(error_str)), now()) {
            RenewOutcome::Denied { error, .. } => {
                assert_eq!(error, expected);
            }
            RenewOutcome::Extended { .. } => panic!("must not renew"),
        }
    }
    // Wrong version on a renewal response is refused, never adopted.
    let wrong_version = {
        let mut v = renew_value(60_000, true);
        v["v"] = serde_json::json!(2);
        encode(&v)
    };
    match broker.renew(&mut lease, &wrong_version, now()) {
        RenewOutcome::Denied { error, .. } => {
            assert_eq!(error, VaultError::UnsupportedVersion);
        }
        RenewOutcome::Extended { .. } => panic!("expected version refusal"),
    }
    // Denials never closed the lifecycle: an in-budget renewal still works.
    match broker.renew(&mut lease, &encode(&renew_value(60_000, true)), now()) {
        RenewOutcome::Extended { .. } => {}
        RenewOutcome::Denied { error, .. } => panic!("expected renewal, got {error:?}"),
    }
    assert_eq!(broker.renewals(), 1);
    // Dispatches: one grant + five refused renewals + one accepted renewal —
    // every refused renewal still dispatched its request frame.
    assert_eq!(broker.vault_dispatches(), 7);
}

// ---------------------------------------------------------------------------
// Revocation — terminal, recorded, fail-closed.
// ---------------------------------------------------------------------------

#[test]
fn revocation_records_and_fails_closed() {
    let mut broker = broker();
    let mut lease = minted_lease(&mut broker);
    // Dispatch the revoke: the id is recorded in the broker's revoked set.
    match broker.revoke(&mut lease, &encode(&revoke_value())) {
        RevokeOutcome::Revoked { audit } => {
            assert_eq!(audit.outcome(), Outcome::Revoked);
        }
        RevokeOutcome::Denied { error, .. } => panic!("expected revoke, got {error:?}"),
    }
    assert_eq!(broker.revocations(), 1);
    assert_eq!(broker.grants(), 1);

    // A second revoke of the same lease denies before any dispatch.
    match broker.revoke(&mut lease, &encode(&revoke_value())) {
        RevokeOutcome::Denied { error, audit } => {
            assert_eq!(error, VaultError::LeaseRevoked);
            assert_eq!(audit.outcome(), Outcome::NoSideEffect);
        }
        RevokeOutcome::Revoked { .. } => panic!("revocation must be terminal"),
    }
    assert_eq!(broker.revocations(), 1);
    assert_eq!(broker.vault_dispatches(), 2);

    // A response naming the revoked id is never adopted as a fresh lease —
    // no handler can launder a revoked lease back into authority.
    let start = now();
    match broker.begin_acquire(&request()) {
        AcquireResult::Requested { .. } => {}
        AcquireResult::Denied { error, .. } => panic!("expected dispatch, got {error:?}"),
    }
    match broker.complete_acquire(&encode(&response_value(60_000, true)), start) {
        AcquireOutcome::Denied { audit, error } => {
            assert_eq!(error, VaultError::LeaseRevoked);
            assert_eq!(audit.outcome(), Outcome::ResponseRejected);
        }
        AcquireOutcome::Granted { .. } => panic!("a revoked id must never be re-granted"),
    }
    assert_eq!(broker.grants(), 1);
    assert_eq!(broker.revocations(), 1);

    // A distinct id still grants fine after revocation: nothing is poisoned.
    let distinct_hex = "44".repeat(16);
    let distinct = {
        let mut v = response_value(60_000, true);
        v["lease_id_hex"] = serde_json::json!(distinct_hex);
        encode(&v)
    };
    match broker.begin_acquire(&request()) {
        AcquireResult::Requested { .. } => {}
        AcquireResult::Denied { error, .. } => panic!("expected dispatch, got {error:?}"),
    }
    match broker.complete_acquire(&distinct, now()) {
        AcquireOutcome::Granted { mut lease, .. } => {
            // ...and the fresh lease renews — its response carries *its* id:
            // the revoked set contains only the original id.
            let fresh_renew = {
                let mut v = renew_value(60_000, true);
                v["lease_id_hex"] = serde_json::json!(distinct_hex);
                encode(&v)
            };
            match broker.renew(&mut lease, &fresh_renew, now()) {
                RenewOutcome::Extended { .. } => {}
                RenewOutcome::Denied { error, .. } => {
                    panic!("a distinct id must renew, got {error:?}")
                }
            }
            // Re-granting the *live* distinct id is refused before revocation.
            let duplicate = {
                let mut v = response_value(60_000, true);
                v["lease_id_hex"] = serde_json::json!(distinct_hex);
                encode(&v)
            };
            match broker.begin_acquire(&request()) {
                AcquireResult::Requested { .. } => {}
                AcquireResult::Denied { error, .. } => panic!("expected dispatch, got {error:?}"),
            }
            match broker.complete_acquire(&duplicate, now()) {
                AcquireOutcome::Denied { error, .. } => {
                    assert_eq!(error, VaultError::LeaseIdInUse);
                }
                AcquireOutcome::Granted { .. } => panic!("a live id must never be re-granted"),
            }
            let distinct_revoke = {
                let mut v = revoke_value();
                v["lease_id_hex"] = serde_json::json!(distinct_hex);
                encode(&v)
            };
            match broker.revoke(&mut lease, &distinct_revoke) {
                RevokeOutcome::Revoked { .. } => {}
                RevokeOutcome::Denied { error, .. } => {
                    panic!("expected revoke, got {error:?}")
                }
            }
        }
        AcquireOutcome::Denied { error, .. } => panic!("expected distinct grant, got {error:?}"),
    }
    assert_eq!(broker.grants(), 2);
    assert_eq!(broker.revocations(), 2);
}

#[test]
fn effects_counted_once_per_event() {
    let mut broker = broker();
    let mut lease = minted_lease(&mut broker);
    assert_eq!(broker.grants(), 1);
    assert_eq!(broker.vault_dispatches(), 1);
    match broker.renew(&mut lease, &encode(&renew_value(60_000, true)), now()) {
        RenewOutcome::Extended { .. } => {}
        RenewOutcome::Denied { error, .. } => panic!("expected renewal, got {error:?}"),
    }
    assert_eq!(broker.renewals(), 1);
    assert_eq!(broker.vault_dispatches(), 2);
    match broker.revoke(&mut lease, &encode(&revoke_value())) {
        RevokeOutcome::Revoked { .. } => {}
        RevokeOutcome::Denied { error, .. } => panic!("expected revoke, got {error:?}"),
    }
    assert_eq!(broker.revocations(), 1);
    assert_eq!(broker.grants(), 1);
    assert_eq!(broker.renewals(), 1);
    assert_eq!(broker.vault_dispatches(), 3);
}

// ---------------------------------------------------------------------------
// No guest credential delivery (INV-003).
// ---------------------------------------------------------------------------

#[test]
fn guest_never_receives_or_supplies_lease_material() {
    let mut broker = broker();
    // The acquire request frame the host builds never contains the lease id:
    // the id is obtained only in Vault's response, and the request frame is
    // constructed from the approved config, not from anything the guest
    // could have named earlier.
    let frame = match broker.begin_acquire(&request()) {
        AcquireResult::Requested { frame, .. } => frame,
        AcquireResult::Denied { error, .. } => panic!("expected dispatch, got {error:?}"),
    };
    let frame_text = String::from_utf8_lossy(&frame).to_string();
    assert!(!frame_text.contains(&lease_id_hex()));
    assert!(frame_text.contains("vault_lease_request"));
    // The lease handle appears in debug output only as a byte count.
    let mut lease = match broker.complete_acquire(&encode(&response_value(60_000, true)), now()) {
        AcquireOutcome::Granted { lease, .. } => lease,
        AcquireOutcome::Denied { error, .. } => panic!("expected grant, got {error:?}"),
    };
    let debug = format!("{lease:?}");
    assert!(!debug.contains(&lease_id_hex()));
    assert!(debug.contains("<32 bytes>"));
    match broker.revoke(&mut lease, &encode(&revoke_value())) {
        RevokeOutcome::Revoked { .. } => {}
        RevokeOutcome::Denied { error, .. } => panic!("expected revoke, got {error:?}"),
    }
}
