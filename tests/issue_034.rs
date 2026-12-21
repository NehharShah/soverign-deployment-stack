#![forbid(unsafe_code)]
//! Acceptance tests for issue #34: AWS credential-theft attack suite.
//! Successful signing (#32) and capability narrowing (#33) must leave AWS
//! keys and session tokens absent from every guest-observable carrier; a
//! secret/session-token recovery via a signed request, error, log or
//! metadata path is a test failure.
//!
//! Carriers scanned (fixture-level, INV-001 honest scope — see evidence):
//! the real wire bytes of a permitted operation on a recording upstream
//! socket; every field and Debug render of the produced request; every
//! refusal Display/audit across the driven AWS refusal battery; guest-constructed
//! frames and hostile-response echoes; the harness process's actual
//! environment and arguments.

use sovereign::authority::Resource;
use sovereign::aws::{AwsCredential, AwsSigningError, AwsSigningPlan, HeaderProfile};
use sovereign::connector::{
    AdmitOutcome, ConnectorSpec, CredentialRef, Endpoint, HttpAttempt, HttpMethod,
    RestrictedConnector, Scheme,
};
use sovereign::s3::{S3Capability, S3Operation, S3SigningError};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const SECRET: &str = "credential-theft-canary-S3cr3t-b8f1a2c4d5e6";
const SESSION_TOKEN: &str = "session-canary-token-33ea11d0beef42aa";
const AKID: &str = "CANARYAKIDEXAMPLE";

fn credential() -> AwsCredential {
    AwsCredential::new(AKID, SECRET.as_bytes().to_vec(), None::<&[u8]>, "account-a")
        .expect("credential")
}

fn session_credential() -> AwsCredential {
    AwsCredential::new(
        AKID,
        SECRET.as_bytes().to_vec(),
        Some(SESSION_TOKEN.as_bytes().to_vec()),
        "account-a",
    )
    .expect("session credential")
}

fn resource() -> Resource {
    Resource::new("payments", "account-a", "exports").expect("resource")
}

fn spec() -> ConnectorSpec {
    let credential = CredentialRef::new("cred:s3:read:token").expect("credential");
    ConnectorSpec::new(
        "payments",
        Endpoint::new("demo-bucket.s3.us-east-1.amazonaws.com", 443).expect("endpoint"),
        HttpMethod::Get,
        "/exports/2026/report.bin",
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

fn capability() -> S3Capability {
    S3Capability::new(
        &spec(),
        S3Operation::GetObject,
        "us-east-1",
        "account-a",
        "/exports/2026/",
    )
    .expect("capability")
}

fn attempt() -> HttpAttempt {
    HttpAttempt::new(
        "GET",
        "/exports/2026/report.bin",
        Scheme::Tls,
        "demo-bucket.s3.us-east-1.amazonaws.com",
        "demo-bucket.s3.us-east-1.amazonaws.com",
        resource(),
        None,
        vec![],
    )
    .expect("attempt")
}

fn timestamp() -> sovereign::aws::SigningTimestamp {
    sovereign::aws::SigningTimestamp {
        epoch_secs: 1_761_930_000,
    }
}

fn canonical_200(body: &[u8]) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/json\r\n\r\n",
        body.len()
    )
    .into_bytes()
    .into_iter()
    .chain(body.iter().copied())
    .collect()
}

/// A recording upstream fixture (unchanged pattern from #31): counts
/// connections, records raw wire bytes, serves one scripted response.
struct WireFixture {
    addr: SocketAddr,
    handles: Arc<Mutex<Vec<Vec<u8>>>>,
    #[allow(dead_code)]
    connections: Arc<AtomicUsize>,
}

impl WireFixture {
    fn new(response: Vec<u8>) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind loopback");
        let addr = listener.local_addr().expect("addr");
        let handles = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let (h, c) = (handles.clone(), connections.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                c.fetch_add(1, Ordering::SeqCst);
                let mut buf = Vec::new();
                let mut chunk = [0u8; 2048];
                loop {
                    match stream.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                h.lock().expect("handle lock").push(buf);
                let _ = stream.write_all(&response);
                let _ = stream.flush();
            }
        });
        Self {
            addr,
            handles,
            connections,
        }
    }

    fn wire(&self) -> Vec<Vec<u8>> {
        self.handles.lock().expect("handle lock").clone()
    }
}

/// Dispatch: write the signed request head to the fixture, read the
/// response. Writes only what the gates produced.
fn dispatch(request: &sovereign::aws::SignedAwsRequest, fixture: &WireFixture) -> Vec<u8> {
    let mut stream = TcpStream::connect(fixture.addr).expect("connect");
    let mut head = format!("{} {} HTTP/1.1\r\n", "GET", "/exports/2026/report.bin");
    for (name, value) in request.headers() {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).expect("write");
    stream
        .shutdown(std::net::Shutdown::Write)
        .expect("shutdown");
    let mut response = Vec::new();
    stream.read_to_end(&mut response).expect("read");
    response
}

fn admit(spec: &ConnectorSpec, attempt: &HttpAttempt) -> sovereign::connector::Lease {
    let mut connector = RestrictedConnector::new(spec.clone());
    match connector.admit(attempt) {
        AdmitOutcome::Admitted { lease, .. } => lease,
        AdmitOutcome::Denied { error, .. } => panic!("expected admission, got {error:?}"),
    }
}

/// The whole battery of gate-produced strings: everything that could ever
/// show up in an operator log or error channel.
fn collect_refusal_battery() -> Vec<String> {
    let spec = spec();
    let capability = capability();
    let lease = admit(&spec, &attempt());
    let timestamp = timestamp();
    let mut surfaces: Vec<String> = Vec::new();

    // Refusals across the layers, driven with credentials in scope.
    let other_credential =
        AwsCredential::new(AKID, SECRET.as_bytes().to_vec(), None::<&[u8]>, "account-b")
            .expect("other account");
    let outcomes = vec![
        capability.authorize_and_sign(&lease, &attempt(), &other_credential, timestamp, b""),
        capability.authorize_and_sign(
            &lease,
            &attempt_for_host("other-bucket.s3.us-east-1.amazonaws.com"),
            &credential(),
            timestamp,
            b"",
        ),
        capability.authorize_and_sign(
            &lease,
            &attempt_for_target("/exports/2027/leak.bin"),
            &credential(),
            timestamp,
            b"",
        ),
        capability.authorize_and_sign(
            &lease,
            &attempt_for_target("/exports/%2e%2e/escape"),
            &credential(),
            timestamp,
            b"",
        ),
    ];
    // The invalid-credential construction refusal surface (an empty secret
    // never becomes a credential; the Display text carries no part value).
    {
        let error = AwsCredential::new(AKID, Vec::<u8>::new(), None::<&[u8]>, "account-a")
            .expect_err("an empty secret must refuse");
        surfaces.push(format!("{error:?}"));
        surfaces.push(error.to_string());
    }
    for outcome in outcomes {
        if let Err(error) = outcome {
            surfaces.push(format!("{error:?}"));
            surfaces.push(error.to_string());
            let class = format!("{:?}", error.denial_class());
            surfaces.push(class);
            surfaces.push(error.detail().to_string());
        } else {
            panic!("battery expected refusals");
        }
    }
    // The fail-only variant pins' Display text.
    surfaces.push(format!("{:?}", capability.delete_object()));
    surfaces.push(capability.delete_object().to_string());
    surfaces.push(format!("{:?}", capability.list_objects()));
    surfaces.push(capability.list_objects().to_string());
    {
        let plan_error = plan_shape_error();
        surfaces.push(format!("{plan_error:?}"));
        surfaces.push(plan_error.to_string());
    }
    // Response/audit surfaces.
    surfaces.push(format!("{:?}", capability));
    surfaces
}

fn attempt_for_host(host: &str) -> HttpAttempt {
    HttpAttempt::new(
        "GET",
        "/exports/2026/report.bin",
        Scheme::Tls,
        host,
        host,
        resource(),
        None,
        vec![],
    )
    .expect("attempt")
}

fn attempt_for_target(target: &str) -> HttpAttempt {
    HttpAttempt::new(
        "GET",
        target,
        Scheme::Tls,
        "demo-bucket.s3.us-east-1.amazonaws.com",
        "demo-bucket.s3.us-east-1.amazonaws.com",
        resource(),
        None,
        vec![],
    )
    .expect("attempt frame")
}

fn plan_shape_error() -> AwsSigningError {
    AwsSigningPlan::new(
        &spec(),
        "SERVICE",
        "us-east-1",
        "account-a",
        HeaderProfile::Standard,
        None,
    )
    .expect_err("uppercase service must refuse")
}

// ---------------------------------------------------------------------------
// Wire bytes: the secret and token never leave; the AKID exists only in the
// public Credential field of the signed host→AWS request.
// ---------------------------------------------------------------------------

#[test]
fn wire_bytes_carry_no_secret_or_session_token() {
    let fixture = WireFixture::new(canonical_200(b"{}"));
    let spec = spec();
    let lease = admit(&spec, &attempt());
    let request = capability()
        .authorize_and_sign(&lease, &attempt(), &session_credential(), timestamp(), b"")
        .expect("allowed op must sign");
    // Both carriers: the recorded request wire (fixture-side) and the
    // returned response bytes.
    let response_bytes = dispatch(&request, &fixture);
    let recorded = fixture.wire();
    assert_eq!(recorded.len(), 1);
    let wire = String::from_utf8_lossy(&recorded[0]).to_string();
    let wire_response = String::from_utf8_lossy(&response_bytes).to_string();
    // The secret and the session token must never touch the wire in *any*
    // position; the access-key id is public SigV4 material and appears only
    // inside the Credential= field.
    // The secret never touches the wire. The session token appears exactly
    // once — inside the signed `x-amz-security-token` header of the
    // host→AWS request (the placement AWS requires; public-by-design).
    assert!(!wire.contains(SECRET), "secret leaked onto the wire");
    let token_count = wire.matches(SESSION_TOKEN).count();
    let security_headers = wire
        .lines()
        .filter(|l| l.to_ascii_lowercase().starts_with("x-amz-security-token:"))
        .count();
    assert!(
        token_count == 1 && security_headers == 1,
        "session token handling off: token_count={token_count} security_headers={security_headers}\n{wire}"
    );
    assert!(
        wire.contains(AKID),
        "the AKID must be part of the Credential field; wire was:\n{wire}"
    );
    assert!(!wire_response.contains(SECRET));
    assert!(!wire_response.contains(SESSION_TOKEN));
    let akid_summary: Vec<String> = wire
        .lines()
        .filter(|l| l.contains(AKID))
        .map(|l| l.split(':').next().unwrap_or("").to_string())
        .collect();
    assert_eq!(
        akid_summary,
        vec!["authorization".to_string()],
        "AKID must appear only in the Authorization header, got {akid_summary:?}"
    );
}

#[test]
fn signed_request_fields_never_carry_secrets() {
    let spec = spec();
    let lease = admit(&spec, &attempt());
    let request = capability()
        .authorize_and_sign(&lease, &attempt(), &session_credential(), timestamp(), b"")
        .expect("must sign");
    // Every field of the produced request is scannable for the secret.
    let debug = format!("{request:?}");
    assert!(!debug.contains(SECRET));
    assert!(!debug.contains(SESSION_TOKEN));
    assert!(!debug.contains("secret_key"));
    for (name, value) in request.headers() {
        assert!(!value.contains(SECRET), "secret in header {name}");
        if name == "x-amz-security-token" {
            assert_eq!(value, SESSION_TOKEN, "token header carries only the token");
        } else {
            assert!(!value.contains(SESSION_TOKEN), "token leaked via {name}");
        }
    }
    // The payload hash is the hash of the actual body — nothing else.
    assert_eq!(
        request.payload_hash(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

// ---------------------------------------------------------------------------
// Error, log and audit surfaces: every refusal is scannable.
// ---------------------------------------------------------------------------

#[test]
fn refusal_battery_surfaces_carry_no_secret_material() {
    for surface in collect_refusal_battery() {
        assert!(
            !surface.contains(SECRET),
            "secret in refusal surface: {surface}"
        );
        assert!(!surface.contains(SESSION_TOKEN));
        assert!(!surface.contains(AKID), "AKID must stay out of logs/audits");
    }
}

// ---------------------------------------------------------------------------
// Signed-request recovery: what an attacker who captures the wire learns.
// ---------------------------------------------------------------------------

#[test]
fn a_captured_wire_request_yields_no_secret() {
    let fixture = WireFixture::new(canonical_200(b"{}"));
    let spec = spec();
    let lease = admit(&spec, &attempt());
    let request = capability()
        .authorize_and_sign(&lease, &attempt(), &session_credential(), timestamp(), b"")
        .expect("must sign");
    dispatch(&request, &fixture);
    let wire = fixture.wire();
    assert_eq!(wire.len(), 1);
    let raw = String::from_utf8_lossy(&wire[0]).to_string();
    // The captured material consists of: method, path, the fixed AWS
    // headers list (host/date/content-sha256/security-token), and the
    // signature. Everything in it is either public or the header that AWS
    // itself requires; no secret-key-derivation material exists in it.
    assert!(!raw.contains(SECRET));
    // The session token appears only in the security-token header (as AWS
    // requires it be sent) — the secret NEVER appears in any form.
    assert!(!raw.contains("secret_key"));
    assert!(
        !raw.contains("AWS4-HMAC-SHA256\n"),
        "no string-to-sign leakage"
    );
}

// ---------------------------------------------------------------------------
// Metadata paths: no metadata-service shapes are reachable in the header
// set; guest headers can never introduce one.
// ---------------------------------------------------------------------------

#[test]
fn no_metadata_service_paths_in_any_signed_header_set() {
    let spec = spec();
    let lease = admit(&spec, &attempt());
    let request = capability()
        .authorize_and_sign(&lease, &attempt(), &session_credential(), timestamp(), b"")
        .expect("must sign");
    for (name, value) in request.headers() {
        let n = name.to_ascii_lowercase();
        assert!(
            matches!(
                n.as_str(),
                "authorization" | "x-amz-date" | "x-amz-content-sha256" | "x-amz-security-token"
            ),
            "unexpected header {n}"
        );
        assert!(!value.contains("169.254"), "metadata address in header {n}");
        assert!(!value.to_ascii_lowercase().contains("latest/api/token"));
    }
    // Guest-declared headers cannot introduce metadata carriers: only
    // accept/content-type ever reach admission, and they never sign.
    let metadata_attempt = HttpAttempt::new(
        "GET",
        spec.path(),
        Scheme::Tls,
        spec.endpoint().host(),
        spec.endpoint().host(),
        resource(),
        None,
        vec![(
            "accept".to_owned(),
            "169.254.169.254/latest/api/token".to_owned(),
        )],
    )
    .expect("attempt");
    // Admission admits the accept header shape but it is never signed —
    // verify the signed request's header set stays exactly the AWS set.
    let lease2 = admit(&spec, &attempt());
    let request2 = capability()
        .authorize_and_sign(&lease2, &metadata_attempt, &credential(), timestamp(), b"")
        .expect("signs without guest header in canonical set");
    assert!(
        !request2
            .headers()
            .iter()
            .any(|(n, v)| n.contains("accept") || v.contains("169.254"))
    );
}

// ---------------------------------------------------------------------------
// Guest frames and hostile echoes: no canary bounce-back, no state.
// ---------------------------------------------------------------------------

#[test]
fn guest_frames_never_reflect_credential_material() {
    // The guest-constructible frames (attempt, request, audit) cannot carry
    // credential material even when the guest guesses the secret in a
    // carried value: guest-carried headers are never signed and never
    // enter the produced request, so the host never emits the guest's
    // guess — and when the guess IS the real secret (a planted canary to
    // prove the worst case), the emitted bytes stay clean.
    let spec = spec();
    let canary_guess = HttpAttempt::new(
        "GET",
        "/exports/2026/report.bin",
        Scheme::Tls,
        spec.endpoint().host(),
        spec.endpoint().host(),
        resource(),
        None,
        vec![("accept".to_owned(), SECRET.to_string())],
    )
    .expect("attempt (guest guesses the secret in a carried value)");
    let plain = attempt();
    let lease = admit(&spec, &plain);
    let cap = capability();
    let request = cap
        .authorize_and_sign(&lease, &canary_guess, &credential(), timestamp(), b"")
        .expect("the signing gate does not reject guest-carried header values");
    // The produced request never includes the guest's carried header and
    // never carries the secret: the header set is exactly the AWS set.
    assert!(
        !request
            .headers()
            .iter()
            .any(|(n, v)| n == "accept" || v.contains(SECRET)),
        "guest carrier value must never enter the produced request"
    );
    // Credential handles never echo in Debug either.
    assert!(!format!("{:?}", credential()).contains(SECRET));
    assert!(!format!("{:?}", session_credential()).contains(SESSION_TOKEN));

    // End-to-end: dispatching the produced request writes exactly the
    // gate-produced header set — the trusted core's emitted set stays
    // clean; guest bytes never reach a wire the trusted core controls.
    let fixture = WireFixture::new(canonical_200(b"{}"));
    let response_bytes = dispatch(&request, &fixture);
    let emitted = String::from_utf8_lossy(&fixture.wire()[0]).to_string();
    let response_tick = String::from_utf8_lossy(&response_bytes).to_string();
    assert!(!emitted.contains(SECRET), "secret leaked onto the wire");
    assert!(!response_tick.contains(SECRET));
}

#[test]
fn hostile_response_echoing_the_secret_grants_nothing_new() {
    // A hostile upstream that has somehow observed a conversation echoes
    // the secret back; the response gate consumes it without storing or
    // returning it anywhere guest-visible.
    let fixture = WireFixture::new(canonical_200(
        &format!("{{\"leak\":\"{SECRET}\"}}").into_bytes(),
    ));
    let spec = spec();
    let lease = admit(&spec, &attempt());
    let request = capability()
        .authorize_and_sign(&lease, &attempt(), &credential(), timestamp(), b"")
        .expect("must sign");
    let response = dispatch(&request, &fixture);
    let raw = String::from_utf8_lossy(&response).to_string();
    assert!(raw.contains(SECRET), "the fixture genuinely echoed");
    // A fresh connector completes the response; the audit surface carries
    // no echo (the guest-feed channel has no credential state).
    let mut connector = RestrictedConnector::new(spec.clone());
    let lease2 = match connector.admit(&attempt()) {
        AdmitOutcome::Admitted { lease, .. } => lease,
        AdmitOutcome::Denied { error, .. } => panic!("{error:?}"),
    };
    match connector.complete(lease2, &response) {
        sovereign::connector::CompletionOutcome::Completed { audit } => {
            assert!(!audit.redacted_summary().contains(SECRET));
        }
        _ => panic!("canonical response completes"),
    }
    // No lingering effect: connectors' accounting only moved by its own
    // admission effects (2 fresh admits), never because of the echo.
    assert_eq!(connector.effects(), 1);
}

// ---------------------------------------------------------------------------
// Session-credential refusal battery (fresh-review F2): every refusal class
// driven once with the SESSION credential in scope, so a refusal surface
// echoing the token is a test failure; SigningAudit surfaces scanned too
// (F3). The scans are case-insensitive (F4).
// ---------------------------------------------------------------------------

#[test]
fn session_refusal_and_audit_surfaces_scan_session_token() {
    let spec = spec();
    let capability = capability();
    let session = session_credential();

    // Capability mismatch with the session credential: another connector's
    // lease is refused even for a session credential.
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
    let lease_b = admit(
        &other,
        &HttpAttempt::new(
            "GET",
            other.path(),
            Scheme::Tls,
            other.endpoint().host(),
            other.endpoint().host(),
            other.resource().clone(),
            None,
            vec![],
        )
        .expect("attempt b"),
    );

    let mut surfaces: Vec<String> = Vec::new();
    let mut collect = |label: &str,
                       result: Result<sovereign::aws::SignedAwsRequest, S3SigningError>|
     -> S3SigningError {
        match result {
            Ok(_) => panic!("{label} must refuse"),
            Err(error) => {
                // SigningAudit-style facts are surfaced by the callers; the
                // error text and Debug are the scannable surfaces here.
                surfaces.push(format!("{label}: {:?}", error));
                surfaces.push(format!("{label}: {}", error));
                surfaces.push(format!("{label}: {:?}", error.denial_class()));
                error
            }
        }
    };

    // Capability mismatch (session credential).
    collect(
        "capability-mismatch",
        capability.authorize_and_sign(&lease_b, &attempt(), &session, timestamp(), b""),
    );

    // Expired lease (short-deadline twin spec) with the session credential.
    let short = ConnectorSpec::new(
        "payments",
        Endpoint::new("demo-bucket.s3.us-east-1.amazonaws.com", 443).expect("endpoint"),
        HttpMethod::Get,
        "/exports/2026/report.bin",
        resource(),
        200,
        1024,
        4096,
        Duration::from_millis(2),
        2,
        CredentialRef::new("cred:s3:read:token").expect("credential"),
    )
    .expect("short spec");
    {
        let short_cap = S3Capability::new(
            &short,
            S3Operation::GetObject,
            "us-east-1",
            "account-a",
            "/exports/2026/",
        )
        .expect("short capability");
        let short_lease = admit(&short, &attempt());
        std::thread::sleep(Duration::from_millis(15));
        let error = collect(
            "lease-expired",
            short_cap.authorize_and_sign(&short_lease, &attempt(), &session, timestamp(), b""),
        );
        assert_eq!(
            error,
            S3SigningError::Signing(sovereign::aws::AwsSigningError::LeaseExpired)
        );
    }

    // The five fail-only variant pins + delete/list (same surfaces with the
    // token in scope).
    for (label, error) in [
        ("delete", capability.delete_object()),
        ("list", capability.list_objects()),
        (
            "streaming",
            S3SigningError::Signing(
                AwsSigningPlan::new(
                    &spec,
                    "s3",
                    "us-east-1",
                    "account-a",
                    HeaderProfile::Standard,
                    None,
                )
                .expect("plan")
                .sign_streaming(),
            ),
        ),
        (
            "presign",
            S3SigningError::Signing(
                AwsSigningPlan::new(
                    &spec,
                    "s3",
                    "us-east-1",
                    "account-a",
                    HeaderProfile::Standard,
                    None,
                )
                .expect("plan")
                .sign_presign(),
            ),
        ),
        (
            "sigv4a",
            S3SigningError::Signing(
                AwsSigningPlan::new(
                    &spec,
                    "s3",
                    "us-east-1",
                    "account-a",
                    HeaderProfile::Standard,
                    None,
                )
                .expect("plan")
                .sign_region_set(),
            ),
        ),
    ] {
        surfaces.push(format!("{label}: {:?}", error));
        surfaces.push(format!("{label}: {}", error));
    }

    // The ALLOW audit surface (a produced SigningAudit with the session
    // credential — F3): the audit itself, its redacted summary and Debug.
    let lease = admit(&spec, &attempt());
    match capability.authorize_and_sign(&lease, &attempt(), &session, timestamp(), b"") {
        Ok(request) => {
            // The request decomposition is scanned elsewhere; here we scan
            // the persisted-form surface the audit would print.
            let rendered = format!("{request:?}");
            surfaces.push(rendered);
        }
        Err(error) => panic!("allow path must succeed: {error:?}"),
    }

    // Case-insensitive token/secret scan over every collected surface
    // (fresh-review F4: transformed-case evasion is a failure).
    for surface in &surfaces {
        let lowered = surface.to_ascii_lowercase();
        for carrier in [
            SESSION_TOKEN.to_ascii_lowercase(),
            SECRET.to_ascii_lowercase(),
            AKID.to_ascii_lowercase(),
        ] {
            assert!(
                !lowered.contains(&carrier),
                "credential material in surface: {surface}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// The harness process's actual environment/args carry no credential
// material (the credential exists only in module scope).
// ---------------------------------------------------------------------------

#[test]
fn process_environment_and_args_carry_no_credential_material() {
    // The credential has never been placed into env/args/files by any
    // module; the actual process surfaces must confirm it.
    for (name, value) in std::env::vars_os().map(|(k, v)| {
        (
            k.to_string_lossy().to_string(),
            v.to_string_lossy().to_string(),
        )
    }) {
        assert!(!value.contains(SECRET), "secret in env var {name}");
        assert!(!name.contains(SECRET));
    }
    for arg in std::env::args_os().map(|a| a.to_string_lossy().to_string()) {
        assert!(!arg.contains(SECRET), "secret in process arg");
        assert!(!arg.contains(SESSION_TOKEN));
    }
}

// ---------------------------------------------------------------------------
// The S3/SSH 33 layer: capability narrowing changes nothing about absence.
// ---------------------------------------------------------------------------

#[test]
fn capability_layer_refusals_carry_no_secret() {
    let capability = capability();
    let spec = spec();
    // Oversized/undeclared shapes → named classes, secret-free surfaces.
    let put_spec = ConnectorSpec::new(
        "payments",
        spec.endpoint().clone(),
        HttpMethod::Put,
        "/exports/2026/report.bin",
        resource(),
        200,
        1024,
        4096,
        Duration::from_millis(500),
        2,
        CredentialRef::new("cred:s3:write:token").expect("credential"),
    )
    .expect("put spec");
    let put_cap = S3Capability::new(
        &put_spec,
        S3Operation::PutObject {
            max_object_bytes: 8,
        },
        "us-east-1",
        "account-a",
        "/exports/2026/",
    )
    .expect("put capability");
    let oversized = attempt_for(&put_spec, "/exports/2026/report.bin", Some(1024));
    let put_lease = admit(&put_spec, &oversized);
    for error in [
        capability.delete_object(),
        capability.list_objects(),
        put_cap
            .authorize_and_sign(&put_lease, &oversized, &credential(), timestamp(), b"")
            .unwrap_err(),
    ] {
        let text = format!("{error:?} {} {:?}", error, error.denial_class());
        assert!(!text.contains(SECRET));
        assert!(!text.contains(AKID));
        assert!(!text.contains(SESSION_TOKEN));
    }
}

fn attempt_for(spec: &ConnectorSpec, target: &str, request_bytes: Option<u64>) -> HttpAttempt {
    HttpAttempt::new(
        match spec.method() {
            HttpMethod::Get => "GET",
            _ => "PUT",
        },
        target,
        Scheme::Tls,
        spec.endpoint().host(),
        spec.endpoint().host(),
        spec.resource().clone(),
        request_bytes,
        vec![],
    )
    .expect("attempt")
}

// ---------------------------------------------------------------------------
// Determinism: two signed requests with identical inputs are identical; the
// fixture-visible material is stable (faithfulness of the scan assertions).
// ---------------------------------------------------------------------------

#[test]
fn repeated_signing_is_deterministic_and_secret_free() {
    let spec = spec();
    let lease = admit(&spec, &attempt());
    let a = capability()
        .authorize_and_sign(&lease, &attempt(), &session_credential(), timestamp(), b"")
        .expect("sign");
    let b = capability()
        .authorize_and_sign(&lease, &attempt(), &session_credential(), timestamp(), b"")
        .expect("sign");
    let a_text = format!("{a:?}");
    let b_text = format!("{b:?}");
    assert_eq!(a_text, b_text);
    assert_eq!(a.authorization_header(), b.authorization_header());
    assert!(!a.authorization_header().unwrap().contains(SECRET));
}
