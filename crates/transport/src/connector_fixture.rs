//! Local fixture that puts the restricted connector behind the guest transport
//! (issue #358). Test evidence only: the admitted operation is dialed in
//! plaintext to a loopback sink that stands in for the approved TLS endpoint.
//!
//! Every guest-declared attempt is scanned and admitted before any connect.
//! The host builds the request; guest-declared headers are never forwarded.
use crate::gateway::{GatewayStats, ResourceClaim};
use serde::{Deserialize, Serialize};
use sovereign::{
    authority::Resource,
    connector::{
        AdmitOutcome, CompletionOutcome, ConnectorError, ConnectorSpec, CredentialRef, Endpoint,
        HttpAttempt, HttpMethod, RestrictedConnector, Scheme,
    },
    secret_egress::scan_body,
};
use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream},
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

const HOST: &str = "records.fixture.test";
const PATH: &str = "/records";
const MAX_REQUEST: u64 = 128;
const MAX_RESPONSE: u64 = 64;
const MAX_WIRE_RESPONSE: u64 = 1024;
const TIMEOUT: Duration = Duration::from_secs(1);

fn denied() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "connector attempt denied")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    version: u8,
    generation: String,
    method: String,
    target: String,
    host: String,
    sni: String,
    resource: ResourceClaim,
    headers: Vec<(String, String)>,
    payload: String,
}

/// Decisions by reason. Keys come from a fixed vocabulary and the summary is
/// the connector's redacted one, so no guest material is ever retained.
#[derive(Clone, Debug, Default, Serialize)]
pub struct AuditSnapshot {
    pub reasons: BTreeMap<String, u64>,
    pub last_connector_audit: Option<String>,
}

/// Host-side view of the decisions. Cloneable, and never reachable by a guest.
#[derive(Clone, Default)]
pub struct AuditLog(Arc<Mutex<AuditSnapshot>>);

impl AuditLog {
    pub fn snapshot(&self) -> AuditSnapshot {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn count(&self, reason: String, summary: Option<String>) {
        let mut log = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        *log.reasons.entry(reason).or_default() += 1;
        if summary.is_some() {
            log.last_connector_audit = summary;
        }
    }
}

/// One exact operation, accepted by trusted host setup for one workload.
pub struct ConnectorFixture {
    workload: String,
    destination: SocketAddr,
    connector: Mutex<RestrictedConnector>,
    audit: AuditLog,
}

impl ConnectorFixture {
    pub fn accept_local(workload: &str, destination: SocketAddr) -> io::Result<Self> {
        if !destination.ip().is_loopback() || destination.port() == 0 {
            return Err(denied());
        }
        let refused = |error: ConnectorError| io::Error::other(error.to_string());
        let spec = ConnectorSpec::new(
            workload,
            Endpoint::new(HOST, 443).map_err(refused)?,
            HttpMethod::Post,
            PATH,
            Resource::new("fixture", "local", "records").map_err(|_| denied())?,
            200,
            MAX_REQUEST,
            MAX_RESPONSE,
            TIMEOUT,
            1,
            CredentialRef::new("cred:fixture:records").map_err(refused)?,
        )
        .map_err(refused)?;
        Ok(Self {
            workload: workload.to_owned(),
            destination,
            connector: Mutex::new(RestrictedConnector::new(spec)),
            audit: AuditLog::default(),
        })
    }

    pub fn audit(&self) -> AuditLog {
        self.audit.clone()
    }

    pub(crate) fn workload(&self) -> &str {
        &self.workload
    }

    fn refuse(&self, stats: &mut GatewayStats, reason: &str) -> io::Error {
        stats.denied += 1;
        self.audit.count(reason.to_owned(), None);
        denied()
    }

    pub(crate) fn invoke(
        &self,
        message: &str,
        principal: &str,
        generation: &str,
        stats: &mut GatewayStats,
    ) -> io::Result<()> {
        let Ok(claim) = serde_json::from_str::<Attempt>(message) else {
            return Err(self.refuse(stats, "Malformed"));
        };
        if claim.version != 1 || claim.generation != generation || principal != self.workload {
            return Err(self.refuse(stats, "BindingMismatch"));
        }
        let Ok(resource) = Resource::new(
            &claim.resource.namespace,
            &claim.resource.owner,
            &claim.resource.name,
        ) else {
            return Err(self.refuse(stats, "Malformed"));
        };
        // The connector sees only the body length, and admission counts an
        // effect, so the body is scanned first.
        if scan_body(claim.payload.as_bytes()).is_some() {
            return Err(self.refuse(stats, "CredentialPattern/payload"));
        }
        let attempt = match HttpAttempt::new(
            &claim.method,
            &claim.target,
            Scheme::Tls,
            &claim.host,
            &claim.sni,
            resource,
            Some(claim.payload.len() as u64),
            claim.headers,
        ) {
            Ok(attempt) => attempt,
            Err(error) => {
                return Err(self.refuse(stats, &format!("{:?}", error.denial_class())));
            }
        };
        let mut connector = self
            .connector
            .lock()
            .map_err(|_| io::Error::other("connector state poisoned"))?;
        let lease = match connector.admit(&attempt) {
            AdmitOutcome::Admitted { lease, audit } => {
                self.audit.count(
                    format!("{:?}", audit.reason()),
                    Some(audit.redacted_summary()),
                );
                lease
            }
            AdmitOutcome::Denied { audit, .. } => {
                stats.denied += 1;
                self.audit.count(
                    format!("{:?}", audit.reason()),
                    Some(audit.redacted_summary()),
                );
                return Err(denied());
            }
        };
        stats.dispatched += 1;
        // A failed exchange still consumes the lease, so the slot is released.
        let response = exchange(self.destination, claim.payload.as_bytes()).unwrap_or_default();
        match connector.complete(lease, &response) {
            CompletionOutcome::Completed { .. } => {
                stats.completed += 1;
                Ok(())
            }
            CompletionOutcome::Rejected { .. } | CompletionOutcome::TimedOut { .. } => {
                stats.failed += 1;
                Err(denied())
            }
        }
    }
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

/// The host-constructed request. Response validation belongs to the connector.
fn exchange(destination: SocketAddr, payload: &[u8]) -> io::Result<Vec<u8>> {
    let deadline = Instant::now() + TIMEOUT;
    let mut stream = TcpStream::connect_timeout(&destination, Duration::from_millis(250))?;
    let mut request = format!(
        "POST {PATH} HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n",
        payload.len()
    )
    .into_bytes();
    request.extend_from_slice(payload);
    stream.set_write_timeout(Some(remaining(deadline)?))?;
    stream.write_all(&request)?;
    let mut response = Vec::new();
    let mut chunk = [0; 256];
    loop {
        stream.set_read_timeout(Some(remaining(deadline)?))?;
        let size = stream.read(&mut chunk)?;
        if size == 0 {
            return Ok(response);
        }
        response.extend_from_slice(&chunk[..size]);
        if response.len() as u64 > MAX_WIRE_RESPONSE {
            return Err(denied());
        }
    }
}
