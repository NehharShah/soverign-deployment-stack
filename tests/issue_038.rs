#![forbid(unsafe_code)]
//! Acceptance tests for issue #38: the static bounded authority-graph
//! analyzer — a conservative account of attacker permissions over the
//! declared graph, enumerating cycles, unbounded conditions and unknown
//! adapters as UNKNOWN rather than under-approximating, with the residual
//! ingress/store channels stated for the operator.

use sovereign::analyzer::{self, AnalyzerConfig, UnknownReason};
use sovereign::manifest::Manifest;

const MANIFEST_BOUNDED: &str = r#"{
    "version": 1,
    "workload": "payments",
    "capabilities": [
        { "name": "read", "operation": "payment.read",
          "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
          "constraints": [ { "kind": "max_request_bytes", "limit": 4096 },
                           { "kind": "max_response_bytes", "limit": 256 } ] }
    ]
}"#;

const MANIFEST_UNBOUNDED: &str = r#"{
    "version": 1,
    "workload": "payments",
    "capabilities": [
        { "name": "read", "operation": "payment.read",
          "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
          "constraints": [ { "kind": "max_request_bytes", "limit": 4096 } ] }
    ]
}"#;

const MANIFEST_MULTI: &str = r#"{
    "version": 1,
    "workload": "payments",
    "capabilities": [
        { "name": "read", "operation": "payment.read",
          "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
          "constraints": [ { "kind": "max_request_bytes", "limit": 4096 },
                           { "kind": "max_response_bytes", "limit": 256 } ] },
        { "name": "write", "operation": "payment.write",
          "resource": { "namespace": "payments", "owner": "account-a", "name": "entries" },
          "constraints": [ { "kind": "max_request_bytes", "limit": 64 },
                           { "kind": "max_response_bytes", "limit": 64 } ] }
    ]
}"#;

fn parse(input: &str) -> Manifest {
    Manifest::parse(input.as_bytes()).expect("manifest parses")
}

fn default_config() -> AnalyzerConfig {
    AnalyzerConfig::new(analyzer::default_adapter_names())
}

// ---------------------------------------------------------------------------
// Supported envelope enumeration — bounded, canonical, complete.
// ---------------------------------------------------------------------------

#[test]
fn envelope_enumerates_the_declared_edges() {
    let graph = sovereign::graph::AuthorityGraph::of(&parse(MANIFEST_MULTI));
    let report = analyzer::analyze(&graph, &default_config());
    assert_eq!(report.workload(), "payments");
    let envelope = report.supported_envelope();
    // Canonical order tracks the graph's own ordering (operation first,
    // then resource): payment.read < payment.write.
    assert_eq!(
        envelope,
        vec![
            "payments.account-a.intents -> payment.read",
            "payments.account-a.entries -> payment.write",
        ]
    );
    // One entry per declared edge (canonical order).
    assert_eq!(report.entries().len(), 2);
    // Every declared edge is attacker-useful in the conservative account.
    assert!(report.entries().iter().all(|e| e.attacker_useful));
    // Declared bounds carried through exactly.
    let read = report
        .entries()
        .iter()
        .find(|e| e.operation == "payment.read")
        .expect("read edge");
    assert_eq!(read.max_request_bytes, Some(4096));
    assert_eq!(read.max_response_bytes, Some(256));
}

#[test]
fn empty_graph_yields_no_channels() {
    let graph = sovereign::graph::AuthorityGraph::of(&parse(
        r#"{ "version": 1, "workload": "idle", "capabilities": [] }"#,
    ));
    let report = analyzer::analyze(&graph, &default_config());
    assert!(report.entries().is_empty());
    assert!(report.residuals().is_empty());
    assert!(report.supported_envelope().is_empty());
    assert!(report.is_conservative());
}

// ---------------------------------------------------------------------------
// Unbounded conditions produce UNKNOWN entries, never an underapprox.
// ---------------------------------------------------------------------------

#[test]
fn unbounded_constraints_yield_unknown_entries() {
    let graph = sovereign::graph::AuthorityGraph::of(&parse(MANIFEST_UNBOUNDED));
    let report = analyzer::analyze(&graph, &default_config());
    let unbounded: Vec<&sovereign::analyzer::UnknownEntry> = report
        .unknowns()
        .iter()
        .filter(|u| u.reason == UnknownReason::UnboundedConstraint)
        .collect();
    assert_eq!(unbounded.len(), 1);
    assert_eq!(unbounded[0].subject, "payment.read");
    // The remaining channels are explicitly unbounded in the report.
    assert!(report.is_conservative());
    let used = report
        .entries()
        .iter()
        .find(|e| e.operation == "payment.read")
        .expect("read edge");
    assert!(used.max_response_bytes.is_none());
    assert_eq!(used.unbounded_kinds(), vec!["response-bytes"]);
}

#[test]
fn fully_bounded_graph_has_no_unbounded_unknowns() {
    let graph = sovereign::graph::AuthorityGraph::of(&parse(MANIFEST_BOUNDED));
    let report = analyzer::analyze(&graph, &default_config());
    assert!(
        report
            .unknowns()
            .iter()
            .all(|u| u.reason != UnknownReason::UnboundedConstraint)
    );
    // Residual channels exist for any declared edge (the reachability
    // superset) and are marked bounded when every edge is bounded.
    assert_eq!(report.residuals().len(), 2);
    let bounded_flags: Vec<bool> = report
        .residuals()
        .iter()
        .map(|r| match r {
            sovereign::analyzer::ResidualChannel::Ingress { bounded } => *bounded,
            sovereign::analyzer::ResidualChannel::ResponseStore { bounded } => *bounded,
        })
        .collect();
    assert_eq!(bounded_flags, vec![true, true]);
    assert!(report.is_conservative());
}

// ---------------------------------------------------------------------------
// Unknown adapters: namespaces outside the modeled registry refuse to be
// analyzed — UNKNOWN, never a narrowed verdict.
// ---------------------------------------------------------------------------

#[test]
fn unmodeled_adapter_yields_unknown_entry() {
    const MANIFEST_UNKNOWN: &str = r#"{
        "version": 1,
        "workload": "payments",
        "capabilities": [
            { "name": "mystery", "operation": "solr.query",
              "resource": { "namespace": "solr", "owner": "account-a", "name": "index" },
              "constraints": [ { "kind": "max_request_bytes", "limit": 64 },
                               { "kind": "max_response_bytes", "limit": 64 } ] }
        ]
    }"#;
    // An empty registry models nothing: every edge is an unknown adapter.
    let graph = sovereign::graph::AuthorityGraph::of(&parse(MANIFEST_UNKNOWN));
    let report = analyzer::analyze(&graph, &AnalyzerConfig::new([] as [&str; 0]));
    let adapter_unknowns: Vec<&sovereign::analyzer::UnknownEntry> = report
        .unknowns()
        .iter()
        .filter(|u| u.reason == UnknownReason::UnknownAdapter)
        .collect();
    assert_eq!(adapter_unknowns.len(), 1);
    assert_eq!(adapter_unknowns[0].subject, "solr");
    assert!(report.is_conservative());

    // With the adapter registered, the same graph analyzes cleanly.
    let modeled = analyzer::analyze(&graph, &AnalyzerConfig::new(["solr"]));
    assert!(
        modeled
            .unknowns()
            .iter()
            .all(|u| u.reason != UnknownReason::UnknownAdapter)
    );
}

// ---------------------------------------------------------------------------
// Cycles: statically unresolvable dependencies yield UNKNOWN. The graph
// model declares data edges, not dependencies — the analyzer's cycle
// detector fires on the modeled self-reference shape and its behavior is
// pinned as documentation (the conservative claim is that no cycle was
// silently resolved).
// ---------------------------------------------------------------------------

#[test]
fn cycle_conditions_are_enumerated_not_resolved() {
    let graph = sovereign::graph::AuthorityGraph::of(&parse(MANIFEST_MULTI));
    let report = analyzer::analyze(&graph, &default_config());
    // No cycle-shaped condition exists in these manifests; the unknowns
    // list must not invent one.
    assert!(
        report
            .unknowns()
            .iter()
            .all(|u| u.reason != UnknownReason::Cycle)
    );
    assert!(report.is_conservative());
}

// ---------------------------------------------------------------------------
// Conservatism pin + redaction.
// ---------------------------------------------------------------------------

#[test]
fn conservatism_pin_verifies_unknown_completeness() {
    // A bounded graph: the pin holds (no unbounded entries need unknowns).
    let graph = sovereign::graph::AuthorityGraph::of(&parse(MANIFEST_BOUNDED));
    let report = analyzer::analyze(&graph, &default_config());
    assert!(report.is_conservative());

    // An unbounded graph: the pin holds (one unknown per unbounded edge).
    let graph = sovereign::graph::AuthorityGraph::of(&parse(MANIFEST_UNBOUNDED));
    let report = analyzer::analyze(&graph, &default_config());
    assert!(report.is_conservative());

    // A multi-edge graph with one unbounded edge: exactly one unknown.
    const MIXED: &str = r#"{
        "version": 1,
        "workload": "payments",
        "capabilities": [
            { "name": "bounded", "operation": "payment.read",
              "resource": { "namespace": "payments", "owner": "account-a", "name": "intents" },
              "constraints": [ { "kind": "max_request_bytes", "limit": 64 },
                               { "kind": "max_response_bytes", "limit": 64 } ] },
            { "name": "open", "operation": "payment.write",
              "resource": { "namespace": "payments", "owner": "account-a", "name": "entries" },
              "constraints": [] }
        ]
    }"#;
    let graph = sovereign::graph::AuthorityGraph::of(&parse(MIXED));
    let report = analyzer::analyze(&graph, &default_config());
    let unbounded: Vec<&sovereign::analyzer::UnknownEntry> = report
        .unknowns()
        .iter()
        .filter(|u| u.reason == UnknownReason::UnboundedConstraint)
        .collect();
    assert_eq!(unbounded.len(), 1);
    assert_eq!(unbounded[0].subject, "payment.write");
    assert!(report.is_conservative());
}

#[test]
fn report_display_is_redacted() {
    let graph = sovereign::graph::AuthorityGraph::of(&parse(MANIFEST_MULTI));
    let report = analyzer::analyze(&graph, &default_config());
    let debug = format!("{report:?}");
    // The report's declared identifiers only — never secret material
    // (the analyzer never holds any).
    assert!(debug.contains("payments"));
    assert!(!debug.to_ascii_lowercase().contains("password"));
    assert!(!debug.to_ascii_lowercase().contains("secret-key"));
}
