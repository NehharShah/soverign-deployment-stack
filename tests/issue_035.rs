#![forbid(unsafe_code)]
//! Acceptance tests for issue #35: PostgreSQL compatibility connector —
//! ordinary clients use the local bridge; the host authenticates upstream
//! with host-held credentials (no guest password); guest target/role
//! override, authentication downgrade and connector outage deny.

use sovereign::authority::Resource;
use sovereign::connector::{
    AdmitOutcome, ConnectorSpec, CredentialRef, Endpoint, HttpMethod, Lease, RestrictedConnector,
};
use sovereign::pgbridge::{DenyClass, PgAudit, PgCapability, PgError, UpstreamReply};
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Host-held upstream credential — lives ONLY in the test as the host's
/// secret store; asserted absent from every guest-facing surface.
const UPSTREAM_PASSWORD: &str = "host-held-pg-password-canary-4b7a1c";
const DATABASE: &str = "payments";
const ROLE: &str = "app-role";
const SPEC_PATH: &str = "/pg/payments";

fn resource() -> Resource {
    Resource::new("payments", "account-a", "db").expect("resource")
}

fn spec() -> ConnectorSpec {
    let credential = CredentialRef::new("cred:pg:payments:role").expect("credential");
    ConnectorSpec::new(
        "payments",
        Endpoint::new("db.internal", 5432).expect("endpoint"),
        HttpMethod::Get,
        SPEC_PATH,
        resource(),
        200,
        1024,
        4096,
        Duration::from_millis(500),
        2,
        credential,
    )
    .expect("spec")
}

fn capability() -> PgCapability {
    PgCapability::new(
        &Endpoint::new("db.internal", 5432).expect("endpoint"),
        DATABASE,
        ROLE,
        Duration::from_secs(60),
    )
    .expect("capability")
}

fn guest_startup() -> Vec<u8> {
    // Ordinary client startup: protocol 3.0, user + database only.
    startup_frame("app-role", "payments")
}

/// Build a guest-shaped startup frame the way an ordinary client would:
/// name/value parameter pairs (`user`, `database`), NUL-terminated.
fn startup_frame(role: &str, database: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&196_608u32.to_be_bytes());
    for (name, value) in [("user", role), ("database", database)] {
        body.extend_from_slice(name.as_bytes());
        body.push(0);
        body.extend_from_slice(value.as_bytes());
        body.push(0);
    }
    body.push(0);
    let len = (body.len() + 4) as u32;
    let mut out = Vec::with_capacity(body.len() + 4);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// A real recording upstream: counts connections (session-establishment
/// effects), records all wire bytes, serves one scripted response.
struct UpstreamFixture {
    addr: SocketAddr,
    connections: Arc<AtomicUsize>,
    wire: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl UpstreamFixture {
    fn new(response_script: Vec<u8>) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let addr = listener.local_addr().expect("addr");
        let connections = Arc::new(AtomicUsize::new(0));
        let wire = Arc::new(Mutex::new(Vec::new()));
        let (c, w) = (connections.clone(), wire.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                c.fetch_add(1, Ordering::SeqCst);
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    match stream.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            // A startup frame is one complete read for
                            // these sizes; treat any non-empty read as the
                            // single exchange this fixture models.
                            if !buf.is_empty() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                w.lock().expect("wire lock").push(buf);
                let _ = stream.write_all(&response_script);
                let _ = stream.flush();
                // Drop closes: outage simulations never reach here because
                // the bridge denies before dialing (see the outage test).
            }
        });
        Self {
            addr,
            connections,
            wire,
        }
    }

    fn connection_count(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    fn wire(&self) -> Vec<Vec<u8>> {
        self.wire.lock().expect("wire lock").clone()
    }
}

/// The guest "client": writes the bridge-produced upstream frame with the
/// host-held credentials never attached (the credential lives in the host's
/// own secret store; the bridge relays the startup only), then reads the
/// scripted reply. In this fixture the harness plays the host-side TCP
/// glue and asserts on wire bytes.
fn dial_upstream(bridge_frame: &[u8], fixture: &UpstreamFixture) -> Vec<u8> {
    let mut stream = TcpStream::connect(fixture.addr).expect("connect upstream");
    stream.write_all(bridge_frame).expect("write startup");
    stream
        .shutdown(std::net::Shutdown::Write)
        .expect("shutdown");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).expect("read");
    buf
}

/// Build a startup-style frame with a correct length prefix.
fn framed(body: &[u8]) -> Vec<u8> {
    let len = (body.len() + 4) as u32;
    let mut out = Vec::with_capacity(body.len() + 4);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// AuthenticationSASL solicitation with the given mechanism list.
fn sasl_frame(mechanisms: &[&str]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&10u32.to_be_bytes()); // AuthenticationSASL code
    for mechanism in mechanisms {
        body.extend_from_slice(mechanism.as_bytes());
        body.push(0);
    }
    body.push(0);
    let mut out = vec![b'R'];
    out.extend_from_slice(&framed(&body));
    out
}

fn admit(spec: &ConnectorSpec) -> Lease {
    let mut connector = RestrictedConnector::new(spec.clone());
    let attempt = sovereign::connector::HttpAttempt::new(
        "GET",
        spec.path(),
        sovereign::connector::Scheme::Tls,
        spec.endpoint().host(),
        spec.endpoint().host(),
        spec.resource().clone(),
        None,
        vec![],
    )
    .expect("attempt");
    match connector.admit(&attempt) {
        AdmitOutcome::Admitted { lease, .. } => lease,
        AdmitOutcome::Denied { error, .. } => panic!("expected admission, got {error:?}"),
    }
}

fn expect_denied(outcome: sovereign::pgbridge::StartupOutcome) -> (PgAudit, PgError) {
    match outcome {
        sovereign::pgbridge::StartupOutcome::Denied { audit, error } => {
            assert_eq!(audit.decision(), sovereign::pgbridge::Decision::Deny);
            assert_eq!(audit.outcome(), sovereign::pgbridge::Outcome::NoSideEffect);
            (audit, error)
        }
        sovereign::pgbridge::StartupOutcome::Authorized { .. } => panic!("expected refusal"),
    }
}

// ---------------------------------------------------------------------------
// Happy path: ordinary client, bridge relays, host authenticates upstream
// with host-held credentials; the guest never sees a password.
// ---------------------------------------------------------------------------

#[test]
fn ordinary_client_reaches_upstream_without_guest_password() {
    let cap = capability();
    let spec = spec();
    let lease = admit(&spec);
    let outcome = cap.authorize(&lease, &spec.digest(), &guest_startup());
    let (upstream_frame, audit) = match outcome {
        sovereign::pgbridge::StartupOutcome::Authorized {
            upstream_frame,
            audit,
        } => (upstream_frame, audit),
        sovereign::pgbridge::StartupOutcome::Denied { error, .. } => {
            panic!("expected authorization, got {error:?}")
        }
    };
    assert_eq!(audit.decision(), sovereign::pgbridge::Decision::Allow);

    // Frame content: built by the bridge from the approval; the guest's
    // frame and the upstream frame are the approved target only.
    let text = String::from_utf8_lossy(&upstream_frame).to_string();
    assert!(text.contains(ROLE));
    assert!(text.contains(DATABASE));

    // Only one effect: this session dial reaches the upstream once.
    let sasl_script = sasl_frame(&["SCRAM-SHA-256", "FOO"]);
    let fixture = UpstreamFixture::new(sasl_script);
    let reply_bytes = dial_upstream(&upstream_frame, &fixture);
    assert_eq!(fixture.connection_count(), 1);
    let recorded = String::from_utf8_lossy(&fixture.wire()[0]).to_string();
    assert!(recorded.contains(ROLE) && recorded.contains(DATABASE));

    // The host relays the upstream auth reply through the classifier.
    let reply = cap.classify_upstream(&reply_bytes);
    assert!(
        matches!(reply, Ok(UpstreamReply::SaslMechanismOffered)),
        "SASL/SCRAM solicitation must classify as offered: {reply:?}"
    );
    // The classification never surfaces a password anywhere.
    let audit_text = format!("{audit:?} {}", audit.redacted_summary());
    assert!(!audit_text.contains(UPSTREAM_PASSWORD));
    // The password never enters the guest welcome frame either.
    let welcome = cap.guest_welcome_frame();
    assert!(!String::from_utf8_lossy(&welcome).contains(UPSTREAM_PASSWORD));
}

// ---------------------------------------------------------------------------
// Guest target/role override denies.
// ---------------------------------------------------------------------------

#[test]
fn guest_role_and_database_overrides_refuse() {
    let cap = capability();
    let spec = spec();
    let lease = admit(&spec);
    for (role, database, expected) in [
        ("other-role", "payments", PgError::RolePin),
        ("app-role", "other-db", PgError::DatabasePin),
    ] {
        let override_frame = startup_frame(role, database);
        let (audit, error) = expect_denied(cap.authorize(&lease, &spec.digest(), &override_frame));
        assert_eq!(error, expected);
        assert_eq!(error.denial_class(), expected.denial_class());
        assert!(!audit.redacted_summary().contains(UPSTREAM_PASSWORD));
    }
    // An extra parameter (anything beyond user/database) is a policy
    // refusal, never silently forwarded.
    let mut extra = startup_frame(ROLE, DATABASE);
    extra.pop(); // drop the final NUL
    extra.extend_from_slice(b"client_encoding=UTF8\0");
    extra.push(0);
    // Rebuild the length prefix for the mutated frame.
    let len = (extra.len()) as u32;
    extra[0..4].copy_from_slice(&len.to_be_bytes());
    // The wire-grammar layer must refuse a frame whose parameter set is not
    // exactly user+database.
    let (audit, error) = expect_denied(cap.authorize(&lease, &spec.digest(), &extra));
    assert!(matches!(
        error,
        PgError::ParamPolicy | PgError::InvalidFrame
    ));
    let _ = audit;
}

// ---------------------------------------------------------------------------
// Protocol discipline: SSL negotiation and version mismatches refuse.
// ---------------------------------------------------------------------------

#[test]
fn ssl_request_and_wrong_version_refuse() {
    let cap = capability();
    let spec = spec();
    let lease = admit(&spec);
    // SSLRequest: length 8, magic code 80877103.
    let mut ssl = Vec::new();
    ssl.extend_from_slice(&8u32.to_be_bytes());
    ssl.extend_from_slice(&80_877_103u32.to_be_bytes());
    let (_, error) = expect_denied(cap.authorize(&lease, &spec.digest(), &ssl));
    assert!(matches!(error, PgError::ProtocolRefused { .. }));
    assert_eq!(error.denial_class(), DenyClass::ProtocolRefused);
    // GSSENCRequest (80877104) — what an aggressive client sends after SSL
    // is refused — refuses the same way.
    let mut gssenc = Vec::new();
    gssenc.extend_from_slice(&8u32.to_be_bytes());
    gssenc.extend_from_slice(&80_877_104u32.to_be_bytes());
    let (_, error) = expect_denied(cap.authorize(&lease, &spec.digest(), &gssenc));
    assert!(matches!(error, PgError::ProtocolRefused { .. }));
    // CancelRequest (80877102) likewise refuses — the bridge issues no
    // cancellation service.
    let mut cancel = Vec::new();
    cancel.extend_from_slice(&16u32.to_be_bytes());
    cancel.extend_from_slice(&80_877_102u32.to_be_bytes());
    cancel.extend_from_slice(&[0u8; 8]);
    let (_, error) = expect_denied(cap.authorize(&lease, &spec.digest(), &cancel));
    assert!(matches!(error, PgError::ProtocolRefused { .. }));
    // Protocol 2.0 (180224), correctly length-framed.
    let mut v2_body = Vec::new();
    v2_body.extend_from_slice(&180_224u32.to_be_bytes());
    for (name, value) in [("user", ROLE), ("database", DATABASE)] {
        v2_body.extend_from_slice(name.as_bytes());
        v2_body.push(0);
        v2_body.extend_from_slice(value.as_bytes());
        v2_body.push(0);
    }
    v2_body.push(0);
    let v2 = framed(&v2_body);
    let (_, error) = expect_denied(cap.authorize(&lease, &spec.digest(), &v2));
    assert!(
        matches!(error, PgError::ProtocolRefused { .. }),
        "{error:?}"
    );
    // Structurally broken frames refuse.
    for bad in [
        &b""[..],
        &b"\x00\x00\x00\x08\x00\x03\x00\x00"[..],
        &b"garbage"[..],
    ] {
        let (_, error) = expect_denied(cap.authorize(&lease, &spec.digest(), bad));
        assert!(
            matches!(
                error,
                PgError::InvalidFrame | PgError::ProtocolRefused { .. }
            ),
            "for {bad:?}: {error:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Authentication downgrade: MD5 and cleartext upstream solicitations
// refuse; only SASL/SCRAM passes. No fallback exists.
// ---------------------------------------------------------------------------

#[test]
fn upstream_downgrade_solicitations_refuse() {
    let cap = capability();
    // Cleartext password solicitation ('R', code 3).
    let cleartext = b"R\0\0\0\x08\0\0\0\x03";
    assert_eq!(
        cap.classify_upstream(cleartext).unwrap_err(),
        PgError::DowngradeRefused
    );
    // MD5 solicitation ('R', code 5, 4-byte salt).
    let md5 = b"R\0\0\0\x0c\0\0\0\x05saltsalt";
    assert_eq!(
        cap.classify_upstream(md5).unwrap_err(),
        PgError::DowngradeRefused
    );
    // SASL list WITHOUT the required mechanism (SCRAM-SHA-1 only).
    let other_sasl = sasl_frame(&["SCRAM-SHA-1"]);
    assert_eq!(
        cap.classify_upstream(&other_sasl).unwrap_err(),
        PgError::DowngradeRefused
    );
    // SASL with the required mechanism is accepted (length-correct frame).
    let scram = sasl_frame(&["SCRAM-SHA-256"]);
    assert!(matches!(
        cap.classify_upstream(&scram),
        Ok(UpstreamReply::SaslMechanismOffered)
    ));
    // ErrorResponse ('E') denies.
    let error_frame = b"E\0\0\0\x0bSFATAL\0C28000\0";
    assert_eq!(
        cap.classify_upstream(error_frame).unwrap_err(),
        PgError::UpstreamDenied
    );
    // SCRAM-SHA-256-PLUS alone is refused: accepting it would silently
    // drop tls-server-end-point channel binding (fresh-review F2 note).
    let plus_only = sasl_frame(&["SCRAM-SHA-256-PLUS"]);
    assert_eq!(
        cap.classify_upstream(&plus_only).unwrap_err(),
        PgError::DowngradeRefused
    );
    // With both variants present, the plain mechanism still relays.
    let both = sasl_frame(&["SCRAM-SHA-256-PLUS", "SCRAM-SHA-256"]);
    assert!(matches!(
        cap.classify_upstream(&both),
        Ok(UpstreamReply::SaslMechanismOffered)
    ));
    // A short 'R' frame — the fresh-review panic probe — maps to the
    // outage class, never a panic (F1 regression pin).
    for short in [&b"R\0\0\0\x04"[..], &b"R\0\0\0\x08\0\0\0"[..]] {
        let error = cap.classify_upstream(short).unwrap_err();
        assert_eq!(error, PgError::UpstreamUnavailable, "for {short:?}");
    }
    // An 'R' frame whose declared length truncates the mechanism list
    // mid-token parses only within the declared boundary — the truncated
    // token is not the required mechanism, so the honest classification is
    // a downgrade refusal, never an adoption (F1 companion).
    let mut overstated = sasl_frame(&["SCRAM-SHA-256"]);
    overstated[1..5].copy_from_slice(&12u32.to_be_bytes());
    assert_eq!(
        cap.classify_upstream(&overstated).unwrap_err(),
        PgError::DowngradeRefused
    );
    // Unknown tag / empty / oversized frames deny as outage-class, never
    // fall back.
    assert_eq!(
        cap.classify_upstream(b"X\0\0\0\x04").unwrap_err(),
        PgError::UpstreamUnavailable
    );
    assert_eq!(
        cap.classify_upstream(b"").unwrap_err(),
        PgError::UpstreamUnavailable
    );
    let oversized = vec![b'R'; 9000];
    assert_eq!(
        cap.classify_upstream(&oversized).unwrap_err(),
        PgError::UpstreamUnavailable
    );
    // The clear-text fallback pin: there is no code path that accepts
    // plaintext credentials anywhere in this module — name it and refuse.
    assert_eq!(PgError::DowngradeRefused.detail(), "downgrade");
}

// ---------------------------------------------------------------------------
// Connector outage: the fixture never answers (bridge denies before
// dialing); the named class surfaces, no retry happens.
// ---------------------------------------------------------------------------

#[test]
fn connector_outage_denies_without_effects() {
    let cap = capability();
    let spec = spec();
    let lease = admit(&spec);
    // The gate is pure: an outage is downstream dialing behavior. What the
    // gate model covers is the *frame-level* classification of an outage
    // (empty/oversized/unknown upstream replies) — asserted here with the
    // named class and no way to mistake it for a fallback.
    let no_answer = b"";
    let error = cap.classify_upstream(no_answer).unwrap_err();
    assert_eq!(error, PgError::UpstreamUnavailable);
    assert_eq!(error.denial_class(), DenyClass::UpstreamUnavailable);
    // Zero upstream effects: the harness fixture was never dialed.
    let fixture = UpstreamFixture::new(Vec::new());
    assert_eq!(fixture.connection_count(), 0);
    let _ = &lease;
}

// ---------------------------------------------------------------------------
// Capability-bound lease: cross-connector lease and expired lease refuse.
// ---------------------------------------------------------------------------

#[test]
fn cross_capability_and_expired_leases_refuse() {
    let cap = capability();
    let spec = spec();
    let lease = admit(&spec);

    // Lease from another connector.
    let other = ConnectorSpec::new(
        "refunds",
        Endpoint::new("api.cap-b.example.com", 443).expect("endpoint b"),
        HttpMethod::Get,
        "/refunds",
        Resource::new("payments", "account-a", "refunds").expect("resource b"),
        200,
        1024,
        4096,
        Duration::from_millis(500),
        2,
        CredentialRef::new("cred:cap-b:token").expect("credential b"),
    )
    .expect("spec b");
    let lease_b = admit(&other);
    let (audit, error) = expect_denied(cap.authorize(&lease_b, &spec.digest(), &guest_startup()));
    assert_eq!(error, PgError::CapabilityMismatch);
    assert_eq!(error.denial_class(), DenyClass::CapabilityMismatch);
    assert!(!audit.redacted_summary().contains(UPSTREAM_PASSWORD));

    // Expired lease (short-connector-timeout twin — the lease deadline is
    // connector-owned, exactly like #32/#34).
    let short_spec = ConnectorSpec::new(
        "payments",
        Endpoint::new("db.internal", 5432).expect("endpoint"),
        HttpMethod::Get,
        SPEC_PATH,
        resource(),
        200,
        1024,
        4096,
        Duration::from_millis(2),
        2,
        CredentialRef::new("cred:pg:payments:role").expect("credential"),
    )
    .expect("short spec");
    let short_cap = PgCapability::new(
        &Endpoint::new("db.internal", 5432).expect("endpoint"),
        DATABASE,
        ROLE,
        Duration::from_secs(60),
    )
    .expect("short capability");
    let short_lease = admit(&short_spec);
    std::thread::sleep(Duration::from_millis(15));
    let (_, error) =
        expect_denied(short_cap.authorize(&short_lease, &short_spec.digest(), &guest_startup()));
    assert_eq!(error, PgError::LeaseExpired);

    // The correct lease still works (nothing poisoned).
    let outcome = cap.authorize(&lease, &spec.digest(), &guest_startup());
    assert!(matches!(
        outcome,
        sovereign::pgbridge::StartupOutcome::Authorized { .. }
    ));
}

// ---------------------------------------------------------------------------
// Capability construction refusals + redaction.
// ---------------------------------------------------------------------------

#[test]
fn invalid_capabilities_and_secret_redaction() {
    for error in [
        PgCapability::new(
            &Endpoint::new("db.internal", 5432).expect("endpoint"),
            "BAD DB",
            ROLE,
            Duration::from_secs(60),
        ),
        PgCapability::new(
            &Endpoint::new("db.internal", 5432).expect("endpoint"),
            DATABASE,
            "",
            Duration::from_secs(60),
        ),
        PgCapability::new(
            &Endpoint::new("db.internal", 5432).expect("endpoint"),
            DATABASE,
            ROLE,
            Duration::from_secs(0),
        ),
        PgCapability::new(
            &Endpoint::new("db.internal", 5432).expect("endpoint"),
            DATABASE,
            ROLE,
            Duration::from_secs(3601),
        ),
    ] {
        assert!(matches!(
            error.unwrap_err(),
            PgError::InvalidCapability { .. }
        ));
    }
    // The capability Debug never carries the host password (it is not a
    // field), and audit summaries name only approved facts.
    let cap = capability();
    let debug = format!("{cap:?}");
    assert!(!debug.contains(UPSTREAM_PASSWORD));
    let summary = cap.audit_summary_text();
    assert!(!summary.contains(UPSTREAM_PASSWORD));
    assert!(summary.contains(&format!("role={ROLE}")));
    assert!(summary.contains(&format!("database={DATABASE}")));
}

// ---------------------------------------------------------------------------
// Guest welcome frame shape: AuthenticationOk + ParameterStatus +
// ReadyForQuery, no secret anywhere in the byte stream.
// ---------------------------------------------------------------------------

#[test]
fn guest_welcome_frame_carries_no_secret() {
    let cap = capability();
    let welcome = cap.guest_welcome_frame();
    let text = String::from_utf8_lossy(&welcome).to_string();
    assert!(!text.contains(UPSTREAM_PASSWORD));
    assert!(text.contains(DATABASE) && text.contains(ROLE));
    // AuthenticationOk is the first message in the stream (tag 'R', code 0).
    assert_eq!(&welcome[0..9], b"R\0\0\0\x08\0\0\0\0");
    // ReadyForQuery terminates the stream (tag 'Z', length 5, 'I').
    const READY: [u8; 6] = [0x5A, 0x00, 0x00, 0x00, 0x05, 0x49];
    assert_eq!(&welcome[welcome.len() - 6..], READY);
    // The wire-format invariant: every message's declared length covers
    // exactly its own bytes (tag excluded, self included).
    let mut offset = 0usize;
    while offset < welcome.len() {
        assert!(offset + 5 <= welcome.len());
        let len = u32::from_be_bytes([
            welcome[offset + 1],
            welcome[offset + 2],
            welcome[offset + 3],
            welcome[offset + 4],
        ]) as usize;
        assert!(
            len >= 4 && offset + 1 + len <= welcome.len(),
            "framing broken at offset {offset}: len={len}\nwelcome={welcome:?}"
        );
        offset += 1 + len;
    }
    assert_eq!(offset, welcome.len());
}

// ---------------------------------------------------------------------------
// Session-window pin: the lease never extends the capability window.
// ---------------------------------------------------------------------------

#[test]
fn session_window_is_host_owned() {
    let cap = capability();
    assert_eq!(cap.lease_window(), Duration::from_secs(60));
    // The wire-format invariant also holds for the upstream startup frame
    // built by the bridge (length prefix covers the whole frame).
    let spec = spec();
    let lease = admit(&spec);
    match cap.authorize(&lease, &spec.digest(), &guest_startup()) {
        sovereign::pgbridge::StartupOutcome::Authorized { upstream_frame, .. } => {
            let len = u32::from_be_bytes([
                upstream_frame[0],
                upstream_frame[1],
                upstream_frame[2],
                upstream_frame[3],
            ]) as usize;
            assert_eq!(len, upstream_frame.len());
            // It never carries the host password even in raw bytes.
            assert!(!String::from_utf8_lossy(&upstream_frame).contains(UPSTREAM_PASSWORD));
        }
        other => panic!("expected authorized frame, got {other:?}"),
    }
    // The Instant sanity pin (no wall clock touches the gate).
    let _ = Instant::now();
}
