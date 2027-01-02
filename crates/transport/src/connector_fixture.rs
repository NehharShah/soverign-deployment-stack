//! Local fixture that puts the restricted connector behind the guest transport
//! (issue #358) and turns each refusal into an operator alert (issue #359). Test evidence only: the admitted operation is dialed in
//! plaintext to a loopback sink that stands in for the approved TLS endpoint.
//!
//! Every guest-declared attempt is scanned and admitted before any connect.
//! The host builds the request; guest-declared headers are never forwarded.
use crate::gateway::{GatewayStats, ResourceClaim};
use serde::{Deserialize, Serialize};
use sovereign::{
    alerter::{ViolationAlert, emit_to_file},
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
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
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
    /// Alerts written to the feed, and alerts the feed refused or failed.
    pub alerts_emitted: u64,
    pub alerts_failed: u64,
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

    fn alerted(&self, emitted: bool) {
        let mut log = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if emitted {
            log.alerts_emitted += 1;
        } else {
            log.alerts_failed += 1;
        }
    }
}

/// Operator alert feed: one bounded JSON line per refused attempt.
struct AlertFeed {
    path: PathBuf,
    max_bytes: u64,
}

/// ISO 8601 UTC from host time (proleptic Gregorian, civil-from-days).
fn utc(seconds: u64) -> String {
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    let shifted = days + 719_468;
    let era = shifted / 146_097;
    let day_of_era = shifted % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3_600,
        rest / 60 % 60,
        rest % 60
    )
}

/// One exact operation, accepted by trusted host setup for one workload.
pub struct ConnectorFixture {
    workload: String,
    destination: SocketAddr,
    connector: Mutex<RestrictedConnector>,
    audit: AuditLog,
    alerts: Option<AlertFeed>,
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
            alerts: None,
        })
    }

    /// Append an alert to `path` for every refused attempt, up to `max_bytes`.
    pub fn with_alert_feed(mut self, path: PathBuf, max_bytes: u64) -> Self {
        self.alerts = Some(AlertFeed { path, max_bytes });
        self
    }

    pub fn audit(&self) -> AuditLog {
        self.audit.clone()
    }

    pub(crate) fn workload(&self) -> &str {
        &self.workload
    }

    /// Count, record and alert on one refusal. `class` and `reason` are fixed
    /// host vocabulary and the principal is the launch binding, so nothing the
    /// guest wrote can reach the feed. A failed alert is counted and never
    /// turns the refusal into an admission.
    fn refuse(
        &self,
        stats: &mut GatewayStats,
        class: &str,
        reason: &str,
        summary: Option<String>,
    ) -> io::Error {
        stats.denied += 1;
        self.audit.count(class.to_owned(), summary);
        if let Some(feed) = &self.alerts {
            let emitted = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .and_then(|now| {
                    ViolationAlert::new(class, reason, &self.workload, utc(now.as_secs())).ok()
                })
                .is_some_and(|alert| emit_to_file(&feed.path, &alert, feed.max_bytes).is_ok());
            self.audit.alerted(emitted);
        }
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
            return Err(self.refuse(
                stats,
                "Malformed",
                "the attempt is not a valid declaration",
                None,
            ));
        };
        if claim.version != 1 || claim.generation != generation || principal != self.workload {
            return Err(self.refuse(
                stats,
                "BindingMismatch",
                "the attempt does not match the launch binding",
                None,
            ));
        }
        let Ok(resource) = Resource::new(
            &claim.resource.namespace,
            &claim.resource.owner,
            &claim.resource.name,
        ) else {
            return Err(self.refuse(
                stats,
                "Malformed",
                "the attempt is not a valid declaration",
                None,
            ));
        };
        // The connector sees only the body length, and admission counts an
        // effect, so the body is scanned first.
        if scan_body(claim.payload.as_bytes()).is_some() {
            return Err(self.refuse(
                stats,
                "CredentialPattern/payload",
                "the payload carries credential material",
                None,
            ));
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
                return Err(self.refuse(
                    stats,
                    &format!("{:?}", error.denial_class()),
                    &error.to_string(),
                    None,
                ));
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
            AdmitOutcome::Denied { audit, error } => {
                return Err(self.refuse(
                    stats,
                    &format!("{:?}", audit.reason()),
                    &error.to_string(),
                    Some(audit.redacted_summary()),
                ));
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

#[cfg(test)]
mod tests {
    use super::utc;

    #[test]
    fn utc_matches_known_instants() {
        for (seconds, text) in [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_399, "2000-02-28T23:59:59Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (1_709_210_096, "2024-02-29T12:34:56Z"),
            (1_798_761_599, "2026-12-31T23:59:59Z"),
            (4_107_542_400, "2100-03-01T00:00:00Z"),
        ] {
            assert_eq!(utc(seconds), text);
        }
    }
}
