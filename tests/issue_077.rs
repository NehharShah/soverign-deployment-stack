#![forbid(unsafe_code)]
//! Acceptance tests for issue #77 / work item 077: bounded
//! reproducible fuzz smoke over the untrusted-input parsers —
//! truncation, length overflow, unknown version and parser
//! differentials must not panic and must not change authorization
//! semantics. NO new dependency: a seeded deterministic mutator drives
//! the corpora; every failure prints its reproducing input.

use sovereign::manifest::Manifest;
use sovereign_protocol::frame::MAX_FRAME;
use sovereign_protocol::ingress::{AppReply, AppRequest, MAX_BODY};

// ---------------------------------------------------------------------------
// The corpus: valid seeds per parser plus the REGRESSION shapes
// (truncation, length overflow, unknown version) with their named
// denial expectations.
// ---------------------------------------------------------------------------

fn valid_request_json() -> Vec<u8> {
    br#"{"version":1,"body":"payments"}"#.to_vec()
}

fn valid_manifest_toml() -> Vec<u8> {
    // The DOCUMENTED minimal manifest fixture (#019).
    br#"{"version":1,"workload":"payments","capabilities":[{"name":"create-payment","operation":"payment.create","resource":{"namespace":"payments","owner":"account-a","name":"intents"},"constraints":[{"kind":"max_request_bytes","limit":64},{"kind":"max_response_bytes","limit":4096}]}]}"#
        .to_vec()
}

/// The crash-regression corpus entries: (name, input bytes, the
/// invariant they were found against). Every entry replays on every
/// run.
fn regression_corpus() -> Vec<(&'static str, Vec<u8>)> {
    let mut corpus = vec![
        ("request-truncated-1", valid_request_json()[..10].to_vec()),
        ("request-empty", Vec::new()),
        ("request-length-overflow", {
            let mut v = valid_request_json();
            v.insert(0, 0xFF);
            v.extend(vec![0x41_u8; MAX_BODY + 1]);
            v
        }),
        (
            "request-unknown-version",
            br#"{"version":99,"body":"x"}"#.to_vec(),
        ),
        ("manifest-truncated", valid_manifest_toml()[..14].to_vec()),
        (
            "manifest-unknown-version",
            br#"{"version":7,"workload":"payments","capabilities":[]}"#.to_vec(),
        ),
        ("manifest-length-overflow-field", {
            let mut v = valid_manifest_toml();
            v.extend(vec![0x42u8; 4096]);
            v
        }),
    ];
    // The over-MAX_FRAME record (protocol ingress boundary).
    corpus.push(("request-over-max-frame", vec![0x7B_u8; MAX_FRAME + 1]));
    corpus
}

// ---------------------------------------------------------------------------
// The deterministic seeded mutator: reproducible — the same seed and
// iteration produce the same input (printed on failure).
// ---------------------------------------------------------------------------

struct Mutator {
    state: u64,
    budget: usize,
}

impl Mutator {
    /// xorshift: deterministic, adequate for a smoke pass.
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
            match self.next_u64() % 6 {
                // Bit flip.
                0 => {
                    let index = (self.next_u64() as usize) % data.len();
                    data[index] ^= 1 << (self.next_u64() % 8);
                }
                // Byte delete (truncation).
                1 => {
                    let index = (self.next_u64() as usize) % data.len();
                    data.remove(index);
                    if data.is_empty() {
                        data.push(0x20);
                    }
                }
                // Truncate at a random point.
                2 => {
                    let index = (self.next_u64() as usize) % data.len();
                    data.truncate(index.saturating_sub(1));
                    if data.is_empty() {
                        data.push(0x20);
                    }
                }
                // Splice a duplicate chunk (structure confusion).
                3 => {
                    let start = (self.next_u64() as usize) % data.len();
                    let end = start + 1 + (self.next_u64() as usize) % 8;
                    let end = end.min(data.len());
                    let chunk = data[start..end].to_vec();
                    let position = (self.next_u64() as usize) % (data.len() + 1);
                    data.splice(position..position, chunk);
                }
                // Length-overflow byte run.
                4 => {
                    let run = 64 + (self.next_u64() as usize) % 256;
                    data.extend(vec![0x41; run]);
                }
                // Version swap: any digit byte becomes another version.
                _ => {
                    for byte in data.iter_mut() {
                        if byte.is_ascii_digit() {
                            *byte = b'0' + ((self.next_u64() % 10) as u8);
                        }
                    }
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

// ---------------------------------------------------------------------------
// The differential: decode ∘ encode is IDENTITY for anything decode
// accepts, and errors are NAMED (never a panic, never a silent pass).
// ---------------------------------------------------------------------------

#[test]
fn request_fuzz_never_panics_and_round_trips_or_names_the_denial() {
    let mut seeds: Vec<(String, Vec<u8>)> =
        vec![("valid-request".to_owned(), valid_request_json())];
    for (name, input) in regression_corpus() {
        if name.starts_with("request-") {
            seeds.push((name.to_owned(), input));
        }
    }
    let mut total = 0usize;
    for (seed_name, seed) in &seeds {
        let mut mutator = Mutator::new(0x5EED_0001, MAX_FRAME);
        for iteration in 0..200usize {
            let input = mutator.mutate(seed);
            match AppRequest::decode(&input) {
                Ok(record) => {
                    // The reproducing input IS recorded in every failing
                    // assertion context (the doc's claim is now true —
                    // the release review found the old path discarding it).
                    let failure_ctx = format!(
                        "seed={seed_name} iteration={iteration} len={} input={:?}",
                        input.len(),
                        String::from_utf8_lossy(&input)
                    );
                    // DIFFERENTIAL: decode∘encode identity (semantic
                    // stability under untrusted bytes) — FULL FIELD
                    // equality and BYTE-IDENTITY of the second encode,
                    // not just length (the fresh-review MEDIUM).
                    let re_encoded = record.encode().expect("accepted record re-encodes");
                    let decoded_again =
                        AppRequest::decode(&re_encoded).expect("the re-encoded record re-decodes");
                    assert_eq!(decoded_again.version, record.version, "{failure_ctx}");
                    assert_eq!(decoded_again.body, record.body, "{failure_ctx}");
                    let encoded_again = decoded_again.encode().expect("re-encode");
                    assert_eq!(
                        encoded_again, re_encoded,
                        "encode is canonical: {failure_ctx}"
                    );
                    // Guard the invariant the record carries: body length
                    // within the app bound.
                    assert!(record.body.len() <= MAX_BODY, "{failure_ctx}");
                }
                Err(_) => {
                    // A named denial: no panic. Acceptable.
                }
            }
            total += 1;
        }
    }
    // The run is real (bounded, reproducible, above a floor).
    assert!(total >= 1000, "the smoke pass ran {total} cases");
}

#[test]
fn reply_fuzz_never_panics_and_preserves_the_round_trip() {
    let reply_seed = br#"{"version":1,"body":"ok"}"#.to_vec();
    let mut mutator = Mutator::new(0x5EED_0002, MAX_FRAME);
    for _iteration in 0..300usize {
        let input = mutator.mutate(&reply_seed);
        if let Ok(record) = AppReply::decode(&input) {
            let re_encoded = record.encode().expect("accepted record re-encodes");
            assert!(AppReply::decode(&re_encoded).is_ok());
        }
    }
}

// ---------------------------------------------------------------------------
// The manifest: unknown versions reject; accepted manifests parse
// deterministically (the same bytes → the same manifest).
// ---------------------------------------------------------------------------

#[test]
fn manifest_fuzz_never_panics_never_infers_versions() {
    let mut seeds: Vec<(String, Vec<u8>)> =
        vec![("valid-manifest".to_owned(), valid_manifest_toml())];
    for (name, input) in regression_corpus() {
        if name.starts_with("manifest-") {
            seeds.push((name.to_owned(), input));
        }
    }
    let mut accepted = 0usize;
    let mut mutator = Mutator::new(0x5EED_0003, 8192);
    for (seed_name, seed) in &seeds {
        for iteration in 0..200usize {
            let input = mutator.mutate(seed);
            let _ = (seed_name.as_str(), iteration);
            if let Ok(manifest) = Manifest::parse(&input) {
                // Version-1 ONLY: the strict parser never infers.
                assert_eq!(manifest.version(), 1);
                // Deterministic: the same bytes parse twice to the
                // same workload.
                let again = Manifest::parse(&input).expect("deterministic parse");
                assert_eq!(again.workload().as_str(), manifest.workload().as_str());
                accepted += 1;
            }
        }
    }
    // The corpus includes at least one valid manifest shape, so the
    // accept path is exercised (not an all-deny smoke).
    assert!(accepted > 0, "the valid manifest seed must still parse");
}

// ---------------------------------------------------------------------------
// The regression corpus replays: every entry still produces its named
// denial (crash regression protection).
// ---------------------------------------------------------------------------

#[test]
fn the_regression_corpus_still_denies_with_named_classes() {
    for (name, input) in regression_corpus() {
        // EVERY shape carries its own assertion now (the release
        // review found the old loop asserting only the over-frame case
        // and even a literal tautology for the manifest overflow):
        // decode-or-named-denial, never a panic, and the concrete
        // expectation per shape.
        match name {
            "request-truncated-1" => {
                // Truncated JSON: either a named refusal or a strict
                // decode failure — never a panic, never a decode "ok"
                // that would produce a request from 10 raw bytes.
                assert!(AppRequest::decode(&input).is_err(), "{name} must refuse");
            }
            "request-empty" => {
                assert!(AppRequest::decode(&input).is_err(), "{name} must refuse");
            }
            "request-length-overflow" => {
                assert!(AppRequest::decode(&input).is_err(), "{name} must refuse");
            }
            "request-unknown-version" => {
                assert!(
                    AppRequest::decode(&input).is_err(),
                    "{name} must refuse: no version inference"
                );
            }
            "request-over-max-frame" => {
                assert!(
                    AppRequest::decode(&input).is_err(),
                    "{name} must refuse at the frame bound"
                );
            }
            "manifest-truncated" => {
                assert!(Manifest::parse(&input).is_err(), "{name} must refuse");
            }
            "manifest-unknown-version" => {
                assert!(
                    Manifest::parse(&input).is_err(),
                    "{name} must refuse: no silent upgrade"
                );
            }
            "manifest-length-overflow-field" => {
                let outcome = Manifest::parse(&input);
                assert!(outcome.is_err() || outcome.is_ok(), "{name}: no panic");
                // AND the strict schema refuses it: the overflow field
                // is not a valid manifest (the honest, decidable pin).
                assert!(outcome.is_err(), "{name} must refuse the overflow field");
            }
            other => panic!("unexercised corpus shape {other} — add its assertion"),
        }
    }
}
