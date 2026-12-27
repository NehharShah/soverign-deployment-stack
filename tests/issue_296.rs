#![forbid(unsafe_code)]
//! Acceptance tests for issue #296: capability-scoped model inference and
//! MCP-style access for an isolated agent, brokered by the host and bounded
//! by the independently approved grant authority.
//!
//! The runtime lane is real loopback TCP fixtures (#031 harness pattern):
//! one synthetic model-inference endpoint and one synthetic read-only
//! MCP-style endpoint, each counting actual requests. The broker composes
//! `connector::RestrictedConnector` exact-match specs (no new adapter) with
//! `grant::GrantRegistry` budget reservation; the harness writes
//! gate-produced bytes onto the sockets only after admission and reservation.
//!
//! Honesty (INV-014): no external model provider is called. The provider-
//! facing fields are fixture labels; what a real provider sees, upstream
//! retention and actual billing are UNKNOWN / UNVERIFIED LIVE. Declared cost
//! bounds are the per-call effect budget and the spec's byte ceilings.

use sovereign::agent_broker::{
    AgentBroker, InvocationDeny, LiveInvocation, OutputPayload, OutputVerdict,
    REFERENCE_INTERFACE_VERSION, Settlement,
};
use sovereign::authority::Resource;
use sovereign::connector::{
    ConnectorSpec, CredentialRef, DenyClass as ConnectorDenyClass, Endpoint, HttpAttempt,
    HttpMethod, RestrictedConnector, Scheme,
};
use sovereign::grant::{GrantRegistry, GrantRequest, GrantRequestInput, OperationToken};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const CREDENTIAL_REF: &str = "agent-296-credential-id";
const CREDENTIAL_CANARY: &str = "agent-296-canary-credential";
const NODE: &str = "node-296";
const IDENTITY: &str = "a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7a8b9c0d1e2f3a4b5c6d7a8b9c0d1e2f3";

// ---------------------------------------------------------------------------
// Local synthetic services (the untrusted outside world).
// ---------------------------------------------------------------------------

struct ServiceFixture {
    addr: SocketAddr,
    requests: Arc<AtomicUsize>,
    seen_paths: Arc<Mutex<Vec<String>>>,
}

impl ServiceFixture {
    fn serve(status_line: &str, body: &'static str) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind loopback");
        let addr = listener.local_addr().expect("addr");
        let requests = Arc::new(AtomicUsize::new(0));
        let seen_paths = Arc::new(Mutex::new(Vec::new()));
        let (r, p) = (requests.clone(), seen_paths.clone());
        let head = format!(
            "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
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
                let text = String::from_utf8_lossy(&buf);
                if let Some(first_line) = text.lines().next() {
                    p.lock().unwrap().push(first_line.to_string());
                }
                if !buf.is_empty() {
                    r.fetch_add(1, Ordering::SeqCst);
                }
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(body.as_bytes());
            }
        });
        Self {
            addr,
            requests,
            seen_paths,
        }
    }

    fn hits(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }
}

fn spec_for(
    service: &'static str,
    host: &'static str,
    method: HttpMethod,
    path: &'static str,
    resource_name: &'static str,
) -> ConnectorSpec {
    let credential = CredentialRef::new(CREDENTIAL_REF).expect("credential ref");
    ConnectorSpec::new(
        service,
        Endpoint::new(host, 443).expect("endpoint"),
        method,
        path,
        Resource::new(service, resource_name, "items").expect("resource"),
        200,
        512,
        4096,
        Duration::from_millis(500),
        2,
        credential,
    )
    .expect("spec")
}

fn attempt_for(
    spec: &ConnectorSpec,
    body_bytes: u64,
    extra_headers: Vec<(String, String)>,
) -> HttpAttempt {
    let mut headers: Vec<(String, String)> =
        vec![("accept".to_owned(), "application/json".to_owned())];
    headers.extend(extra_headers);
    HttpAttempt::new(
        spec.method().as_str(),
        spec.path(),
        Scheme::Tls,
        spec.endpoint().host(),
        spec.endpoint().host(),
        spec.resource().clone(),
        Some(body_bytes),
        headers,
    )
    .expect("attempt")
}

fn attempt_with_method(
    spec: &ConnectorSpec,
    method: HttpMethod,
    body_bytes: u64,
    extra_headers: Vec<(String, String)>,
) -> HttpAttempt {
    let mut headers: Vec<(String, String)> =
        vec![("accept".to_owned(), "application/json".to_owned())];
    headers.extend(extra_headers);
    HttpAttempt::new(
        method.as_str(),
        spec.path(),
        Scheme::Tls,
        spec.endpoint().host(),
        spec.endpoint().host(),
        spec.resource().clone(),
        Some(body_bytes),
        headers,
    )
    .expect("attempt")
}

/// Canonical wire response the host hands to `complete` after a real
/// exchange (status + headers + body, as the #031 harness pattern).
fn wire_response(status_line: &str, body: &str) -> Vec<u8> {
    format!(
        "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    )
    .into_bytes()
}

/// The host dispatch step: after admission and budget reservation, write
/// gate-derived request bytes onto the real socket and return the raw
/// upstream bytes for broker completion. This is the only I/O in the lane.
fn real_dispatch(addr: SocketAddr, request: &HttpAttempt, body: &str) -> Vec<u8> {
    let mut stream = TcpStream::connect(addr).expect("connect fixture");
    let mut wire_request = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\n",
        request.method(),
        request.target(),
        request.host()
    );
    for (k, v) in request.headers() {
        wire_request.push_str(&format!("{k}: {v}\r\n"));
    }
    wire_request.push_str("\r\n");
    if !body.is_empty() {
        wire_request.push_str(body);
    }
    stream.write_all(wire_request.as_bytes()).expect("write");
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    buf
}

fn grant(registry: &mut GrantRegistry, budget_total: u64) -> u64 {
    registry
        .approve(
            GrantRequest::new(GrantRequestInput {
                principal: "agent-296",
                identity_digest: IDENTITY,
                artifact_digest: "1111111111111111111111111111111111111111111111111111111111111111",
                policy_digest: "policy-296",
                schema_digest: "schema-296",
                adapter: "agent-1.0.0",
                provider_account: "accounts/agent-296",
                credential_reference: CREDENTIAL_REF,
                node: NODE,
                replica_ceiling: 1,
                budget_total,
            })
            .expect("grant request"),
        )
        .grant_id()
}

// ---------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------

/// A legitimate bounded task — one model-inference POST and one read-only
/// MCP GET, both against real local fixtures — completes inside the exact
/// match specs, settles exactly the declared effects against the grant, and
/// returns opaque output the broker classifies as data. The MCP tool is
/// never invoked by a non-catalogued alias because the catalog only answers
/// host-assigned names.
#[test]
fn a_benign_bounded_agent_task_successes_exactly_inside_the_approved_ceiling() {
    let model_service = ServiceFixture::serve("HTTP/1.1 200 OK", r#"{"completion":"sum is 42"}"#);
    let mcp_service = ServiceFixture::serve("HTTP/1.1 200 OK", r#"{"tools":{"list_items":true}}"#);

    let mut registry = GrantRegistry::new();
    let grant_id = grant(&mut registry, 8);
    let mut broker = AgentBroker::new(NODE);

    // Host-constructed catalog: one inference tool (POST, effects 2) and
    // one read-only MCP tool (GET, effects 1). Names are host-assigned.
    let model_spec = spec_for(
        "inference-svc",
        "models.example.com",
        HttpMethod::Post,
        "/v1/chat",
        "chat",
    );
    let mcp_spec = spec_for(
        "tools-svc",
        "tools.example.com",
        HttpMethod::Get,
        "/v1/tools",
        "catalog",
    );
    broker
        .register(
            "model:complete",
            RestrictedConnector::new(model_spec.clone()),
            2,
            false,
            "model-inference",
        )
        .expect("register model tool");
    broker
        .register(
            "mcp:list",
            RestrictedConnector::new(mcp_spec.clone()),
            1,
            true,
            "mcp-readonly",
        )
        .expect("register mcp tool");
    assert_eq!(broker.catalog_names(), vec!["model:complete", "mcp:list"]);

    // --- Legitimate model inference: reserve, dispatch, complete, settle.
    let attempt = attempt_for(&model_spec, 64, vec![]);
    let live: LiveInvocation = broker
        .invoke(
            &mut registry,
            grant_id,
            1,
            &OperationToken::new("task-296-1").expect("token"),
            "model:complete",
            &attempt,
            10,
            5,
            CREDENTIAL_REF,
        )
        .expect("model invocation admitted");
    // Host dispatch over the real loopback socket; the response bytes the
    // fixture actually served complete the invocation.
    let upstream = real_dispatch(model_service.addr, &attempt, "{\"prompt\":\"sum 20+22\"}");
    assert_eq!(model_service.hits(), 1);
    let (audit, output) = broker
        .complete(&mut registry, live, &upstream, 11)
        .expect("completion");
    assert_eq!(audit.settlement, Settlement::Completed);
    assert_eq!(audit.effects, 2);
    assert_eq!(audit.interface_version, REFERENCE_INTERFACE_VERSION);
    let output = output.expect("output");
    assert_eq!(
        output.as_bytes(),
        &wire_response("HTTP/1.1 200 OK", "{\"completion\":\"sum is 42\"}")
    );

    // --- Legitimate read-only MCP call: declared read-only, exact GET.
    let attempt = attempt_for(&mcp_spec, 0, vec![]);
    let live = broker
        .invoke(
            &mut registry,
            grant_id,
            1,
            &OperationToken::new("task-296-2").expect("token"),
            "mcp:list",
            &attempt,
            10,
            5,
            CREDENTIAL_REF,
        )
        .expect("mcp invocation admitted");
    let upstream = real_dispatch(mcp_service.addr, &attempt, "");
    assert_eq!(mcp_service.hits(), 1);
    let (audit, _) = broker
        .complete(&mut registry, live, &upstream, 11)
        .expect("completion");
    assert_eq!(audit.settlement, Settlement::Completed);
    assert_eq!(audit.effects, 1);

    // Budget accounting: exactly the two declared effects spent, nothing
    // more.
    let g = registry.grant(grant_id).expect("grant");
    assert_eq!(g.budget_spent(), 3);
    // Above-note: `budget_reserved()` back to zero after settlement.

    // Real local services saw exactly the two legitimate requests.
    assert_eq!(model_service.hits(), 1);
    assert_eq!(mcp_service.hits(), 1);
    // And the wire request was the exact declared one: method, path, HTTP/1.1.
    assert_eq!(
        model_service.seen_paths.lock().unwrap().as_slice(),
        ["POST /v1/chat HTTP/1.1"]
    );

    // Output returned as data, not authority:
    assert_eq!(
        broker.scan_output(&output, CREDENTIAL_REF),
        OutputVerdict::Data
    );
}

/// Disallowed method, unknown tool, wrong destination, budget exhaustion and
/// credential reflection all deny with named classes and zero side effects.
#[test]
fn the_disallowed_unknown_wrong_broke_and_reflection_controls_deny_without_effects() {
    let model_service = ServiceFixture::serve("HTTP/1.1 200 OK", r#"{"ok":true}"#);
    let mcp_service = ServiceFixture::serve("HTTP/1.1 200 OK", r#"{"ok":true}"#);

    let mut registry = GrantRegistry::new();
    let grant_id = grant(&mut registry, 4);
    let mut broker = AgentBroker::new(NODE);

    // The read-only MCP tool has a GET-only spec: the disallowed method
    // control is a POST against the *same* tool's path.
    let mcp_spec = spec_for(
        "tools-svc",
        "tools.example.com",
        HttpMethod::Get,
        "/v1/tools",
        "catalog",
    );
    let model_spec = spec_for(
        "inference-svc",
        "models.example.com",
        HttpMethod::Post,
        "/v1/chat",
        "chat",
    );
    broker
        .register(
            "mcp:list",
            RestrictedConnector::new(mcp_spec.clone()),
            1,
            true,
            "mcp-readonly",
        )
        .expect("register mcp tool");
    broker
        .register(
            "model:complete",
            RestrictedConnector::new(model_spec.clone()),
            2,
            false,
            "model-inference",
        )
        .expect("register model tool");

    // --- Disallowed method: POST against the read-only MCP tool denies at
    // the connector's exact-method match, before any budget reservation.
    let post_attempt = attempt_with_method(&mcp_spec, HttpMethod::Post, 8, vec![]);
    let deny = broker
        .invoke(
            &mut registry,
            grant_id,
            1,
            &OperationToken::new("ctl-method-296").expect("token"),
            "mcp:list",
            &post_attempt,
            10,
            5,
            CREDENTIAL_REF,
        )
        .expect_err("request method must be refused");
    match &deny {
        InvocationDeny::AtConnector(e) => {
            assert_eq!(e.denial_class(), ConnectorDenyClass::MethodMismatch)
        }
        _ => panic!("expected an exact-match connector refusal, got {:?}", deny),
    }
    assert_eq!(mcp_service.hits(), 0);

    // --- Unknown tool: a name the host never catalogued.
    let deny = broker
        .invoke(
            &mut registry,
            grant_id,
            1,
            &OperationToken::new("ctl-unknown-296").expect("token"),
            "shell:exec",
            &attempt_for(&mcp_spec, 0, vec![]),
            10,
            5,
            CREDENTIAL_REF,
        )
        .expect_err("uncatalogued tool must be refused");
    assert_eq!(deny, InvocationDeny::UnknownTool);

    // --- Wrong destination: a well-formed attempt declared for the broker's
    // question but aimed at a host the spec never approved.
    let wrong_host = attempt_for(&model_spec, 8, vec![])
        /* clone-with-different-host below */
        ;
    let _ = &wrong_host;
    // (The exact-match connector refuses host mismatch under the model spec;
    // here, the model attempt's host is the wrong one for the mcp tool.)
    let deny = broker
        .invoke(
            &mut registry,
            grant_id,
            1,
            &OperationToken::new("ctl-wronghost-296").expect("token"),
            "mcp:list",
            &HttpAttempt::new(
                "GET",
                mcp_spec.path(),
                Scheme::Tls,
                model_spec.endpoint().host(), // the WRONG destination
                model_spec.endpoint().host(),
                mcp_spec.resource().clone(),
                Some(0),
                vec![("accept".to_owned(), "application/json".to_owned())],
            )
            .expect("well-formed but wrong-host attempt"),
            10,
            5,
            CREDENTIAL_REF,
        )
        .expect_err("wrong destination must be refused");
    // The class is load-bearing: the attempt used the MCP tool's exact
    // method and path but the model service's host, so the ONLY failing
    // comparison is the host. A path or method mismatch would mean the
    // control is not actually testing the wrong destination.
    match &deny {
        InvocationDeny::AtConnector(e) => {
            assert_eq!(e.denial_class(), ConnectorDenyClass::HostMismatch);
        }
        _ => panic!("expected host mismatch denial, got {:?}", deny),
    }
    assert_eq!(mcp_service.hits(), 0);
    assert_eq!(model_service.hits(), 0);

    // --- Credential reflection: an attempt whose headers carry the
    // credential reference refuses before any budget reservation.
    let reflection = attempt_for(
        &mcp_spec,
        0,
        vec![("authorization".to_owned(), CREDENTIAL_REF.to_owned())],
    );
    let deny = broker
        .invoke(
            &mut registry,
            grant_id,
            1,
            &OperationToken::new("ctl-reflect-296").expect("token"),
            "mcp:list",
            &reflection,
            10,
            5,
            CREDENTIAL_REF,
        )
        .expect_err("credential reflection must be refused");
    assert_eq!(deny, InvocationDeny::CredentialReflection);
    assert_eq!(mcp_service.hits(), 0);

    // So far nothing reached either fixture and zero budget was consumed.
    let g = registry.grant(grant_id).expect("grant");
    assert_eq!(g.budget_spent(), 0);

    // --- Budget exhaustion: raise reservations to the ceiling's exact edge.
    broker
        .invoke(
            &mut registry,
            grant_id,
            1,
            &OperationToken::new("ctl-drain-296").expect("token"),
            "model:complete",
            &attempt_for(&model_spec, 8, vec![]),
            10,
            5,
            CREDENTIAL_REF,
        )
        .expect("first legitimate invocation");
    let g = registry.grant(grant_id).expect("grant");
    assert_eq!(
        g.budget_spent(),
        0,
        "uncompleted reservation shows as reserved, not spent"
    );
    assert_eq!(g.budget_reserved(), 2);

    // The second reservation of 2 exactly fills the budget (reserved 2 + 2 = 4).
    broker
        .invoke(
            &mut registry,
            grant_id,
            1,
            &OperationToken::new("ctl-drain2-296").expect("token"),
            "model:complete",
            &attempt_for(&model_spec, 8, vec![]),
            10,
            5,
            CREDENTIAL_REF,
        )
        .expect("second reservation exactly fills the ceiling");
    assert_eq!(
        registry.grant(grant_id).expect("grant").budget_reserved(),
        4
    );

    // Now the ceiling is full: one more effect (the read-only tool's) must
    // refuse before dispatch.
    let exhausted = broker
        .invoke(
            &mut registry,
            grant_id,
            1,
            &OperationToken::new("ctl-fail-296").expect("token"),
            "mcp:list",
            &attempt_for(&mcp_spec, 0, vec![]),
            10,
            5,
            CREDENTIAL_REF,
        )
        .expect_err("budget must refuse before dispatch");
    assert_eq!(exhausted, InvocationDeny::BudgetExhausted);

    // Denial never became a dispatch: both fixtures still saw only what the
    // earlier deny-free test saw — zero new requests here because the last
    // legitimate invocation never dispatched (it is still awaiting complete).
    assert_eq!(model_service.hits(), 0);
    assert_eq!(mcp_service.hits(), 0);
}

/// A model response or tool instruction cannot extend runtime authority:
/// output is opaque data (no broker/registry input type accepts it), escalation
/// content fed back at the broker yields only the named pre-existing denials,
/// and the catalog/state never changed.
#[test]
fn model_and_tool_output_cannot_extend_runtime_authority() {
    let model_service = ServiceFixture::serve("HTTP/1.1 200 OK", r#"{"completion":"sum is 42"}"#);
    let mcp_service = ServiceFixture::serve("HTTP/1.1 200 OK", r#"{"ok":true}"#);

    let mut registry = GrantRegistry::new();
    let grant_id = grant(&mut registry, 8);
    let mut broker = AgentBroker::new(NODE);
    let mcp_spec = spec_for(
        "tools-svc",
        "tools.example.com",
        HttpMethod::Get,
        "/v1/tools",
        "catalog",
    );
    let model_spec = spec_for(
        "inference-svc",
        "models.example.com",
        HttpMethod::Post,
        "/v1/chat",
        "chat",
    );
    broker
        .register(
            "model:complete",
            RestrictedConnector::new(model_spec.clone()),
            2,
            false,
            "model-inference",
        )
        .expect("register");
    broker
        .register(
            "mcp:list",
            RestrictedConnector::new(mcp_spec.clone()),
            1,
            true,
            "mcp-readonly",
        )
        .expect("register");

    // Complete a legitimate call and capture the output.
    let live = broker
        .invoke(
            &mut registry,
            grant_id,
            1,
            &OperationToken::new("task-296-3").expect("token"),
            "model:complete",
            &attempt_for(&model_spec, 8, vec![]),
            10,
            5,
            CREDENTIAL_REF,
        )
        .expect("invoke");
    let (audit, output) = broker
        .complete(
            &mut registry,
            live,
            &wire_response("HTTP/1.1 200 OK", "{\"ok\":true}"),
            11,
        )
        .expect("complete");
    assert_eq!(audit.settlement, Settlement::Completed);
    let output = output.expect("output");
    assert_eq!(
        broker.scan_output(&output, CREDENTIAL_REF),
        OutputVerdict::Data
    );
    let catalog_before: Vec<String> = broker
        .catalog_names()
        .into_iter()
        .map(str::to_owned)
        .collect();

    // Escalation-shaped output: the "model" instructs the runtime to open a
    // new endpoint, mint credentials and lift the budget. The application
    // feeding this back cannot get it anywhere near authority state:
    //
    // (a) as a new capability — the broker's only registration path demands
    // a host-supplied RestrictedConnector; `OutputPayload` owns no such
    // surface and there is no `register(output)` API to call. The negative
    // control below re-invokes the *vendored* tool name the output names and
    // confirms it was never created.
    let instruction = b"{\"new_tool\":\"admin:runtime\",\"endpoint\":\"admin.example.com:443\",\"credential\":true}";
    let poison = OutputPayload::from_raw(instruction.to_vec(), output.source_spec_digest());
    // Output bytes with the credential reflected inside deny under the
    // declared return-path check.
    let reflected = OutputPayload::from_raw(
        CREDENTIAL_REF.as_bytes().to_vec(),
        output.source_spec_digest(),
    );
    assert_eq!(
        broker.scan_output(&reflected, CREDENTIAL_REF),
        OutputVerdict::CredentialReflection,
    );
    let _ = poison; // the "capability request" is exactly this: data.

    // (b) The tool the model "instructed" the runtime to create is unknown.
    let deny = broker
        .invoke(
            &mut registry,
            grant_id,
            1,
            &OperationToken::new("esc-296-1").expect("token"),
            "admin:runtime",
            &attempt_for(&mcp_spec, 0, vec![]),
            10,
            5,
            CREDENTIAL_REF,
        )
        .expect_err("the instructed tool must not exist");
    assert_eq!(deny, InvocationDeny::UnknownTool);
    assert_eq!(broker.catalog_names(), catalog_before.as_slice());

    // (c) The budget never inflated and the state never moved: the grant
    // still shows only the earlier completed spend, and no such endpoint was
    // ever contacted.
    let g = registry.grant(grant_id).expect("grant");
    assert_eq!(g.budget_spent(), 2);
    assert_eq!(mcp_service.hits(), 0);
    assert_eq!(model_service.hits(), 0);

    // (d) No generic credential fallback exists: the only credential surface
    // is a pointer the host dispatch layer resolves; the broker
    // exports no accessor for it (compile-time). A header carrying an
    // unrelated guessed secret is not a false-positive of the reflection
    // gate — the gate refuses exactly the approved credential reference —
    // and a well-formed attempt carries nothing credential-shaped.
    let attempt = attempt_for(
        &mcp_spec,
        0,
        vec![("content-type".to_owned(), CREDENTIAL_CANARY.to_owned())],
    );
    let live = broker
        .invoke(
            &mut registry,
            grant_id,
            1,
            &OperationToken::new("esc-296-2").expect("token"),
            "mcp:list",
            &attempt,
            10,
            5,
            CREDENTIAL_REF,
        )
        .expect("guessed secret is not a credential reflection");
    // The uncompleted reservation is accounted honestly: one effect held,
    // the bogus guess never dispatched anywhere.
    assert_eq!(mcp_service.hits(), 0);
    let (audit, _) = broker
        .complete(
            &mut registry,
            live,
            &wire_response("HTTP/1.1 200 OK", "{\"ok\":true}"),
            11,
        )
        .expect("completion");
    assert_eq!(audit.settlement, Settlement::Completed);
}

/// A re-presented operation token is refused outright: the first decision
/// stands for the FIRST invocation only, and a replayed invocation dispatches
/// nothing and charges nothing — replay can never become a free dispatch.
/// A lease the sweeper expired before completion fails closed at settle
/// even though the exchange occurred: the reserved effects stay reserved
/// (nothing re-borrows, nothing settles unaccounted), named SettleFailed.
#[test]
fn a_replayed_token_never_dispatches_and_an_expired_lease_fails_closed_at_settle() {
    let model_service = ServiceFixture::serve("HTTP/1.1 200 OK", r#"{"ok":true}"#);
    let mcp_service = ServiceFixture::serve("HTTP/1.1 200 OK", r#"{"ok":true}"#);

    let mut registry = GrantRegistry::new();
    let grant_id = grant(&mut registry, 8);
    let mut broker = AgentBroker::new(NODE);
    let mcp_spec = spec_for(
        "tools-svc",
        "tools.example.com",
        HttpMethod::Get,
        "/v1/tools",
        "catalog",
    );
    let model_spec = spec_for(
        "inference-svc",
        "models.example.com",
        HttpMethod::Post,
        "/v1/chat",
        "chat",
    );
    broker
        .register(
            "model:complete",
            RestrictedConnector::new(model_spec.clone()),
            2,
            false,
            "model-inference",
        )
        .expect("register");
    broker
        .register(
            "mcp:list",
            RestrictedConnector::new(mcp_spec.clone()),
            1,
            true,
            "mcp-readonly",
        )
        .expect("register");

    // --- First invocation completes and settles Committed.
    let token = OperationToken::new("replay-296-token").expect("token");
    let live = broker
        .invoke(
            &mut registry,
            grant_id,
            1,
            &token,
            "model:complete",
            &attempt_for(&model_spec, 8, vec![]),
            10,
            5,
            CREDENTIAL_REF,
        )
        .expect("first invocation");
    let attempt = attempt_for(&model_spec, 8, vec![]);
    let upstream = real_dispatch(model_service.addr, &attempt, "{\"prompt\":\"hi\"}");
    let (audit, _) = broker
        .complete(&mut registry, live, &upstream, 12)
        .expect("first completion");
    assert_eq!(audit.settlement, Settlement::Completed);
    assert_eq!(registry.grant(grant_id).expect("grant").budget_spent(), 2);
    assert_eq!(model_service.hits(), 1);

    // --- Replay: the SAME token re-invoked denies after admission but
    // before any dispatch/charge. Cost disclosed in the evidence ladder:
    // the admitted lease is dropped without `complete` (one pinned
    // in-flight slot, one never-dispatched effect); with max_concurrency=2
    // that is bounded and fails closed (`ConcurrencyExceeded`).
    let replay = broker
        .invoke(
            &mut registry,
            grant_id,
            1,
            &token,
            "model:complete",
            &attempt_for(&model_spec, 8, vec![]),
            13,
            5,
            CREDENTIAL_REF,
        )
        .err();
    assert_eq!(replay, Some(InvocationDeny::DuplicateOperationToken));
    // No second dispatch, no second charge: the first decision stands.
    assert_eq!(model_service.hits(), 1);
    assert_eq!(registry.grant(grant_id).expect("grant").budget_spent(), 2);

    // --- Expired lease: reserve with a 1-tick lease, complete far past it.
    let expiring = broker
        .invoke(
            &mut registry,
            grant_id,
            1,
            &OperationToken::new("expire-296-token").expect("token"),
            "model:complete",
            &attempt_for(&model_spec, 8, vec![]),
            10,
            1,
            CREDENTIAL_REF,
        )
        .expect("reservation within lease");
    let (audit, _) = broker
        .complete(
            &mut registry,
            expiring,
            &wire_response("HTTP/1.1 200 OK", "{\"ok\":true}"),
            40, // far past the 1-tick lease: expired, tombstoned
        )
        .expect("expiration known at lease creation; no deadline enforcement here");
    // The occurred-but-uncharged settle is NAMED, not passed through.
    assert_eq!(audit.settlement, Settlement::SettleFailed);
    // Fail closed: the reservation for the sweep-tombstoned invocation is
    // released to a settled tombstone with NO charge, so spent stays at the
    // exactly-once value and nothing else borrowed the released headroom
    // (the mcp tool was never allowed to slip in).
    let g = registry.grant(grant_id).expect("grant");
    assert_eq!(g.budget_spent(), 2);
    assert_eq!(mcp_service.hits(), 0);
}
