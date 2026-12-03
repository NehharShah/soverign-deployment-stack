#![forbid(unsafe_code)]
//! Acceptance tests for issue #78 / work item 078: connector fuzz —
//! the normalization/signing/role input adapters driven by the seeded
//! mutator with an UPSTREAM-SIDE EFFECT ORACLE: a fuzz case resolves
//! to a named denial or an ALLOWED outcome whose guest-influenced
//! dimensions exactly equal the approved plan. Ambiguous inputs can
//! never produce upstream effects different from the approved
//! operation.

use sovereign::authority::Resource;
use sovereign::connector::{
    AdmitOutcome, AuditDecision, ConnectorError, ConnectorOutcome, ConnectorSpec, CredentialRef,
    Endpoint, HttpAttempt, HttpMethod, RestrictedConnector, Scheme,
};
use sovereign_protocol::frame::MAX_FRAME;

// Reuse the 077 mutator primitive (inlined, same construction).
struct Mutator {
    state: u64,
    budget: usize,
}

impl Mutator {
    fn new(seed: u64, budget: usize) -> Self {
        Self {
            state: seed | 1,
            budget,
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    fn mutate(&mut self, input: &[u8]) -> Vec<u8> {
        let mut data = input.to_vec();
        if data.is_empty() {
            data.push(0x20);
        }
        let passes = (self.next_u64() % 3) + 1;
        for _ in 0..passes {
            match self.next_u64() % 5 {
                0 => {
                    let index = (self.next_u64() as usize) % data.len();
                    data[index] ^= 1 << (self.next_u64() % 8);
                }
                1 => {
                    let index = (self.next_u64() as usize) % data.len();
                    data.remove(index);
                    if data.is_empty() {
                        data.push(0x20);
                    }
                }
                2 => {
                    let index = (self.next_u64() as usize) % data.len();
                    data.truncate(index.saturating_sub(1));
                    if data.is_empty() {
                        data.push(0x20);
                    }
                }
                3 => {
                    let run = 32 + (self.next_u64() as usize) % 128;
                    data.extend(std::iter::repeat_n(0x41_u8, run));
                }
                _ => {
                    let position = (self.next_u64() as usize) % (data.len() + 1);
                    data.insert(position, b'/');
                }
            }
        }
        let capped = self.budget.max(1);
        data.truncate(capped);
        if data.is_empty() {
            data.push(0x20);
        }
        data
    }
}

fn approved_spec() -> ConnectorSpec {
    let resource = Resource::new("payments", "account-a", "intents").expect("resource");
    ConnectorSpec::new(
        "payments-workload",
        Endpoint::new("payments-api.acme.internal", 9443).expect("endpoint"),
        HttpMethod::Post,
        "/v1/intents",
        resource,
        200,
        256,
        4096,
        std::time::Duration::from_secs(10),
        2,
        CredentialRef::new("payments-connector").expect("credential"),
    )
    .expect("spec")
}

fn gateway() -> RestrictedConnector {
    RestrictedConnector::new(approved_spec())
}

fn approved_attempt() -> HttpAttempt {
    HttpAttempt::new(
        "POST",
        "/v1/intents",
        Scheme::Tls,
        "PAYMENTS-API.ACME.INTERNAL", // case-insensitive host normalization
        "payments-api.acme.internal",
        Resource::new("payments", "account-a", "intents").expect("resource"),
        Some(64),
        vec![("Accept".to_owned(), "application/json".to_owned())],
    )
    .expect("attempt")
}

fn resource_mismatch() -> Resource {
    Resource::new("payments", "account-b", "other").expect("resource")
}

// ---------------------------------------------------------------------------
// The oracle differential under fuzz.
// ---------------------------------------------------------------------------

#[test]
fn fuzzed_attempts_never_admit_a_drifted_effect() {
    let mut gateway = gateway();
    let baseline = approved_attempt();
    // The approved attempt IS admittable (the accept path live).
    assert!(matches!(
        gateway.admit(&baseline),
        AdmitOutcome::Admitted { .. }
    ));
    // The fuzz: mutate every guest-influenced dimension; the oracle is
    // the (decision, effect) pair — a DENY must carry
    // ConnectorOutcome::NoSideEffect, and NO DENIED case may carry a
    // dispatch effect.
    let dimensions: Vec<Vec<u8>> = vec![
        b"POST".to_vec(),
        b"/v1/intents".to_vec(),
        b"payments-api.acme.internal".to_vec(),
    ];
    let mut total = 0usize;
    let mut allowed = 0usize;
    for seed_name in ["method", "target", "host"] {
        let dimension = &dimensions[match seed_name {
            "method" => 0,
            "target" => 1,
            _ => 2,
        }];
        let mut mutator = Mutator::new(0x5EED_0001, 128);
        for _iteration in 0..150usize {
            let mutated_bytes = mutator.mutate(dimension);
            let mutated_text = String::from_utf8_lossy(&mutated_bytes).to_string();
            let attempt = if seed_name == "method" {
                HttpAttempt::new(
                    mutated_text.as_str(),
                    "/v1/intents",
                    Scheme::Tls,
                    "payments-api.acme.internal",
                    "payments-api.acme.internal",
                    Resource::new("payments", "account-a", "intents").expect("resource"),
                    Some(64),
                    vec![],
                )
            } else if seed_name == "target" {
                HttpAttempt::new(
                    "POST",
                    mutated_text.as_str(),
                    Scheme::Tls,
                    "payments-api.acme.internal",
                    "payments-api.acme.internal",
                    Resource::new("payments", "account-a", "intents").expect("resource"),
                    Some(64),
                    vec![],
                )
            } else {
                HttpAttempt::new(
                    "POST",
                    "/v1/intents",
                    Scheme::Tls,
                    mutated_text.as_str(),
                    "payments-api.acme.internal",
                    Resource::new("payments", "account-a", "intents").expect("resource"),
                    Some(64),
                    vec![],
                )
            };
            let attempt = match attempt {
                Ok(attempt) => attempt,
                Err(_) => {
                    // Construction refusal is a named class — no side
                    // effect possible.
                    total += 1;
                    continue;
                }
            };
            match gateway.admit(&attempt) {
                AdmitOutcome::Admitted { .. } => {
                    allowed += 1;
                    // The ONLY admittable shape is the EXACT approved
                    // attempt: any mutated dimension that admits must be
                    // byte-equal to the baseline attempt's dimension
                    // (case-normalized host only).
                    if seed_name == "method" {
                        assert_eq!(
                            attempt.method(),
                            "POST",
                            "a fuzzed method admitted ({seed_name})"
                        );
                    } else if seed_name == "target" {
                        assert_eq!(attempt.target(), "/v1/intents");
                    } else {
                        assert!(
                            attempt
                                .host()
                                .eq_ignore_ascii_case("payments-api.acme.internal")
                        );
                    }
                }
                AdmitOutcome::Denied { audit, .. } => {
                    assert_eq!(
                        audit.decision(),
                        AuditDecision::Deny,
                        "a denied attempt carried a non-deny decision"
                    );
                    // The outcome oracle (the fresh-review F4 pin: every
                    // deny path carries NoSideEffect).
                    assert_eq!(audit.outcome(), ConnectorOutcome::NoSideEffect);
                }
            }
            total += 1;
        }
    }
    assert!(total >= 450, "the smoke ran {total} cases");
    // Admissions under this deterministic seed stay possible (a double
    // flip or an ascii-case host variant); their exact-dimension
    // equality is asserted inside the loop.
    let _ = allowed;
}

#[test]
fn fuzzed_resources_never_reach_the_upstream() {
    let mut gateway = gateway();
    let mut mutator = Mutator::new(0x5EED_0002, 128);
    let mut total = 0usize;
    for _iteration in 0..100usize {
        let namespace = String::from_utf8_lossy(&mutator.mutate(b"payments")).to_string();
        let name = String::from_utf8_lossy(&mutator.mutate(b"intents")).to_string();
        // The Resource constructor is the boundary; malformed refuses.
        let Ok(resource) = Resource::new(namespace.as_str(), "account-a", name.as_str()) else {
            total += 1;
            continue;
        };
        let Ok(attempt) = HttpAttempt::new(
            "POST",
            "/v1/intents",
            Scheme::Tls,
            "payments-api.acme.internal",
            "payments-api.acme.internal",
            resource,
            Some(64),
            vec![],
        ) else {
            total += 1;
            continue;
        };
        match gateway.admit(&attempt) {
            AdmitOutcome::Admitted { .. } => {
                // Admitted ONLY for the exact approved resource (the
                // fresh-review F3 pin: the arm carries the equality).
                let approved = Resource::new("payments", "account-a", "intents").expect("resource");
                assert_eq!(*attempt.resource(), approved, "a drifted resource admitted");
            }
            AdmitOutcome::Denied { audit, .. } => {
                assert_eq!(audit.decision(), AuditDecision::Deny);
                assert_eq!(audit.outcome(), ConnectorOutcome::NoSideEffect);
            }
        }
        total += 1;
    }
    assert!(total >= 100, "the smoke ran {total} cases");
}

// ---------------------------------------------------------------------------
// The fuzzed RESOURCE admission parity: the approved resource admits,
// a different resource denies with a named class and NO effect.
// ---------------------------------------------------------------------------

#[test]
fn resource_differential_is_named_denial_without_effect() {
    let mut gateway = gateway();
    let d = resource_mismatch();
    let attempt = HttpAttempt::new(
        "POST",
        "/v1/intents",
        Scheme::Tls,
        "payments-api.acme.internal",
        "payments-api.acme.internal",
        d,
        Some(64),
        vec![],
    )
    .expect("attempt");
    match gateway.admit(&attempt) {
        AdmitOutcome::Denied { audit, error } => {
            assert_eq!(audit.decision(), AuditDecision::Deny);
            assert_eq!(audit.outcome(), ConnectorOutcome::NoSideEffect);
            assert!(matches!(error, ConnectorError::ResourceMismatch));
        }
        AdmitOutcome::Admitted { .. } => panic!("a widened resource admitted"),
    }
}

// ---------------------------------------------------------------------------
// The regression corpus: truncation, over-frame, ambiguity shapes.
// ---------------------------------------------------------------------------

#[test]
fn the_regression_corpus_never_admits_an_ambiguous_shape() {
    let mut gateway = gateway();
    for (name, bytes) in [
        ("truncated-method", b"PO".to_vec()),
        ("over-frame-method", vec![b'P'; MAX_FRAME + 1]),
        ("absolute-form-target", b"https://evil.example/x".to_vec()),
        ("traversal-target", b"/v1/../admin".to_vec()),
        ("encoded-target", b"/v1/%2e%2e/admin".to_vec()),
        ("sni-splice", b"evil.payments-api.acme.internal".to_vec()),
    ] {
        let text = String::from_utf8_lossy(&bytes).to_string();
        let attempt = match HttpAttempt::new(
            if name.contains("method") {
                text.as_str()
            } else {
                "POST"
            },
            if name.contains("target") {
                text.as_str()
            } else {
                "/v1/intents"
            },
            Scheme::Tls,
            if name.contains("gateway-sni") {
                text.as_str()
            } else {
                "payments-api.acme.internal"
            },
            if name.contains("sni-splice") {
                text.as_str()
            } else {
                "payments-api.acme.internal"
            },
            Resource::new("payments", "account-a", "intents").expect("resource"),
            Some(64),
            vec![],
        ) {
            Ok(attempt) => attempt,
            Err(_) => continue, // named construction denial
        };
        match gateway.admit(&attempt) {
            AdmitOutcome::Admitted { .. } => panic!(
                "an ambiguous regression shape ({name}) admitted: upstream effect divergence"
            ),
            AdmitOutcome::Denied { audit, .. } => {
                assert_eq!(audit.outcome(), ConnectorOutcome::NoSideEffect);
            }
        }
    }
}
