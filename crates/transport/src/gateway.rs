//! Narrow local fixture gateway. Host acceptance is explicit and immutable;
//! declarations and evidence metadata never act as admission decisions.
//!
//! This is not a production connector, policy compiler or signed approval verifier.
use crate::connector_fixture::ConnectorFixture;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sovereign::authority::{Capability, Constraint, Operation, Resource};
use sovereign_protocol::frame;
use std::{
    io,
    net::{SocketAddr, TcpStream},
    time::Duration,
};

fn denied() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "gateway request denied")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ResourceClaim {
    pub(crate) namespace: String,
    pub(crate) owner: String,
    pub(crate) name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub(crate) version: u8,
    pub(crate) generation: String,
    pub(crate) capability: String,
    pub(crate) operation: String,
    pub(crate) resource: ResourceClaim,
    pub(crate) payload: String,
}

#[derive(Clone, Copy)]
enum Mode {
    Framed,
    Http,
}

/// An explicit acceptance of one test-only authority by trusted host setup.
/// The private fields prevent a guest deserializer from constructing a grant.
/// Recreating an endpoint does not inherit this object automatically.
pub struct FixturePolicy {
    capability: Capability,
    destination: SocketAddr,
    max_request: u64,
    max_response: u64,
    artifact: String,
    digest: String,
    mode: Mode,
}

impl FixturePolicy {
    /// Accept only an exact local fixture operation and both byte constraints.
    /// The host caller must verify artifact bytes and own the loopback sink.
    /// The digest binds configuration; it is not an approval signature.
    pub fn accept_local_fixture(
        capability: Capability,
        destination: SocketAddr,
        artifact: &str,
    ) -> io::Result<Self> {
        Self::accept(capability, destination, artifact, Mode::Framed)
    }

    /// Explicitly accept one local HTTP POST /records operation. This constructor
    /// never grants general HTTP or destination reachability to the guest.
    pub fn accept_local_http_fixture(
        capability: Capability,
        destination: SocketAddr,
        artifact: &str,
    ) -> io::Result<Self> {
        Self::accept(capability, destination, artifact, Mode::Http)
    }

    fn accept(
        capability: Capability,
        destination: SocketAddr,
        artifact: &str,
        mode: Mode,
    ) -> io::Result<Self> {
        if !destination.ip().is_loopback()
            || destination.port() == 0
            || artifact.len() != 64
            || !artifact
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || capability.operation().as_str() != "fixture.record"
            || capability.resource()
                != &Resource::new("fixture", "local", "records").map_err(|_| denied())?
        {
            return Err(denied());
        }
        let mut max_request = None;
        let mut max_response = None;
        for constraint in capability.constraints() {
            match constraint {
                Constraint::MaxRequestBytes(value) => max_request = Some(value.get()),
                Constraint::MaxResponseBytes(value) => max_response = Some(value.get()),
            }
        }
        let (max_request, max_response) = (
            max_request.ok_or_else(denied)?,
            max_response.ok_or_else(denied)?,
        );
        if max_request > 64 || max_response > 64 {
            return Err(denied());
        }
        let mut snapshot = serde_json::json!({
            "semantics": "local-record-echo-v1", "artifact": artifact,
            "workload": capability.workload().as_str(), "capability": capability.name(),
            "operation": capability.operation().as_str(),
            "resource": [capability.resource().namespace(), capability.resource().owner(), capability.resource().name()],
            "max_request_bytes": max_request, "max_response_bytes": max_response,
            "destination": destination.to_string()
        });
        if matches!(mode, Mode::Http) {
            snapshot["semantics"] = serde_json::json!("local-http-record-echo-v1");
            snapshot["method"] = serde_json::json!("POST");
            snapshot["path"] = serde_json::json!("/records");
        }
        let digest: String = Sha256::digest(serde_json::to_vec(&snapshot)?)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        Ok(Self {
            capability,
            destination,
            max_request,
            max_response,
            artifact: artifact.into(),
            digest,
            mode,
        })
    }

    pub fn digest(&self) -> &str {
        &self.digest
    }
    pub fn artifact(&self) -> &str {
        &self.artifact
    }
    pub(crate) fn workload(&self) -> &str {
        self.capability.workload().as_str()
    }

    // Parsing and every authorization/response-size check happen before connect.
    fn authorize(&self, message: &str, principal: &str, generation: &str) -> io::Result<Request> {
        let request: Request = match self.mode {
            Mode::Framed => serde_json::from_str(message).map_err(|_| denied())?,
            Mode::Http => crate::http_fixture::decode(message, self.destination)?,
        };
        let operation = Operation::new(&request.operation).map_err(|_| denied())?;
        let resource = Resource::new(
            &request.resource.namespace,
            &request.resource.owner,
            &request.resource.name,
        )
        .map_err(|_| denied())?;
        if request.version != 1
            || request.generation != generation
            || principal != self.workload()
            || request.capability != self.capability.name()
            || operation != *self.capability.operation()
            || resource != *self.capability.resource()
            || request.payload.is_empty()
            || request.payload.len() as u64 > self.max_request
            || request.payload.len() as u64 > self.max_response
        {
            return Err(denied());
        }
        Ok(request)
    }
}

/// Counters distinguish authorization rejection from dispatch failure: an error
/// after a write may have committed an effect. There are no automatic retries.
#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct GatewayStats {
    pub denied: u64,
    pub dispatched: u64,
    pub completed: u64,
    pub failed: u64,
}

/// Default state has no authority. Only a trusted host can install fixture policy.
#[derive(Default)]
pub(crate) struct Gateway {
    policy: Option<FixturePolicy>,
    connector: Option<ConnectorFixture>,
}

impl Gateway {
    pub(crate) fn new(policy: Option<FixturePolicy>) -> Self {
        Self {
            policy,
            connector: None,
        }
    }

    pub(crate) fn connector(fixture: ConnectorFixture) -> Self {
        Self {
            policy: None,
            connector: Some(fixture),
        }
    }

    pub(crate) fn invoke(
        &self,
        message: &str,
        principal: &str,
        generation: &str,
        stats: &mut GatewayStats,
    ) -> io::Result<()> {
        if let Some(connector) = &self.connector {
            return connector.invoke(message, principal, generation, stats);
        }
        let authorized = self.policy.as_ref().ok_or_else(denied).and_then(|policy| {
            policy
                .authorize(message, principal, generation)
                .map(|request| (policy, request))
        });
        let (policy, request) = match authorized {
            Ok(value) => value,
            Err(error) => {
                stats.denied += 1;
                return Err(error);
            }
        };
        stats.dispatched += 1;
        let result = (|| {
            if matches!(policy.mode, Mode::Http) {
                return crate::http_fixture::exchange(
                    policy.destination,
                    request.payload.as_bytes(),
                    policy.max_response,
                );
            }
            let mut stream =
                TcpStream::connect_timeout(&policy.destination, Duration::from_millis(250))?;
            frame::send(&mut stream, request.payload.as_bytes())?;
            let response = frame::receive(&mut stream, frame::TIMEOUT)?;
            if response.len() as u64 > policy.max_response || response != request.payload.as_bytes()
            {
                return Err(io::Error::other("fixture response mismatch"));
            }
            Ok(())
        })();
        match &result {
            Ok(()) => stats.completed += 1,
            Err(_) => stats.failed += 1,
        }
        result
    }
}
