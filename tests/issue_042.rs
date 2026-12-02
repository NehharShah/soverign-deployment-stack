#![forbid(unsafe_code)]
//! Acceptance tests for issue #42: the authority revision diff — added,
//! removed and changed capabilities, limits and provider mappings are all
//! visible between two revisions, directions are explicit, retargets are
//! unordered (never no-op), renames are not guessed, and equal shapes are
//! stated rather than silently folded away.

use sovereign::authority::{Capability, Constraint, Operation, Resource, Workload};
use sovereign::manifest::Manifest;
use sovereign::revisions::{
    AuthorityChange, ChangeDirection, OperationChange, Retarget, RevisionDiff,
};

fn manifest(name: &str, caps: &[(&str, &str, Resource, Vec<Constraint>)]) -> Manifest {
    let entries: Vec<Capability> = caps
        .iter()
        .map(|(cap, op, resource, constraints)| {
            Capability::new(
                *cap,
                Workload::new(name).unwrap(),
                Operation::new(*op).unwrap(),
                resource.clone(),
                constraints.clone(),
            )
            .expect("capability")
        })
        .collect();
    serialize_manifest(name, &entries)
}

fn resource(namespace: &str, owner: &str, name: &str) -> Resource {
    Resource::new(namespace, owner, name).expect("resource")
}

fn serialize_manifest(workload: &str, caps: &[Capability]) -> Manifest {
    let mut json = format!("{{\"version\":1,\"workload\":{workload:?},\"capabilities\":[");
    for (index, capability) in caps.iter().enumerate() {
        if index > 0 {
            json.push(',');
        }
        json.push_str(&format!(
            "{{\"name\":{:?},\"operation\":{:?},\"resource\":{{\"namespace\":{:?},\"owner\":{:?},\"name\":{:?}}},\"constraints\":[",
            capability.name(),
            capability.operation().as_str(),
            capability.resource().namespace(),
            capability.resource().owner(),
            capability.resource().name(),
        ));
        for (constraint_index, constraint) in capability.constraints().iter().enumerate() {
            if constraint_index > 0 {
                json.push(',');
            }
            let (kind, limit) = match constraint {
                Constraint::MaxRequestBytes(limit) => ("max_request_bytes", limit.get()),
                Constraint::MaxResponseBytes(limit) => ("max_response_bytes", limit.get()),
            };
            json.push_str(&format!("{{\"kind\":{kind:?},\"limit\":{limit}}}"));
        }
        json.push_str("]}");
    }
    json.push_str("]}");
    Manifest::parse(json.as_bytes()).expect("manifest grammar")
}

fn diff_shapes(earlier: &Manifest, later: &Manifest) -> Vec<(&'static str, String)> {
    let diff = RevisionDiff::between(earlier, later).expect("same workload");
    diff.entries()
        .iter()
        .map(|change| (change.label(), change.name().to_owned()))
        .collect()
}

// ---------------------------------------------------------------------------
// Added / removed capabilities — the "newly granted operations" surface.
// ---------------------------------------------------------------------------

#[test]
fn added_and_removed_capabilities_are_reported_with_their_tuple() {
    let earlier = manifest(
        "payments",
        &[(
            "read-orders",
            "orders.read",
            resource("svc", "acme", "orders"),
            vec![],
        )],
    );
    let later = manifest(
        "payments",
        &[
            (
                "read-orders",
                "orders.read",
                resource("svc", "acme", "orders"),
                vec![],
            ),
            (
                "create-charges",
                "charges.create",
                resource("svc", "acme", "charges"),
                vec![],
            ),
        ],
    );
    let diff = RevisionDiff::between(&earlier, &later).expect("same workload");
    let shapes = diff_shapes(&earlier, &later);
    assert_eq!(
        shapes,
        [
            ("added", "create-charges".to_owned()),
            ("unchanged", "read-orders".to_owned()),
        ]
    );
    // The added tuple is exact — not a name with guessed semantics.
    for change in diff.entries() {
        if let AuthorityChange::Added { declared, .. } = change {
            assert_eq!(declared.operation(), "charges.create");
            assert_eq!(declared.namespace(), "svc");
            assert_eq!(declared.owner(), "acme");
            assert_eq!(declared.resource_name(), "charges");
        }
    }
    let counts = diff.counts();
    assert_eq!((counts.added, counts.unchanged), (1, 1));
    assert_eq!(counts.visible_changes(), 1);
    // An added capability is a widening of the declared authority.
    assert_eq!(counts.widenings, 0); // counted per constraint delta, never hidden
    assert_eq!(
        diff_shapes(&later, &earlier),
        [
            ("removed", "create-charges".to_owned()),
            ("unchanged", "read-orders".to_owned()),
        ]
    );
}

#[test]
fn removed_capability_carries_the_withdrawn_tuple() {
    let earlier = manifest(
        "payments",
        &[(
            "refund",
            "charges.refund",
            resource("svc", "acme", "charges"),
            vec![],
        )],
    );
    let later = manifest("payments", &[]);
    let diff = RevisionDiff::between(&earlier, &later).expect("same workload");
    for change in diff.entries() {
        if let AuthorityChange::Removed { declared, .. } = change {
            assert_eq!(declared.operation(), "charges.refund");
        } else {
            panic!("expected removed, got {change:?}");
        }
    }
    assert_eq!(diff.counts().removed, 1);
}

// ---------------------------------------------------------------------------
// Constraint relaxation and tightening — in all four directions.
// ---------------------------------------------------------------------------

#[test]
fn constraint_changes_carry_explicit_directions_all_four_ways() {
    let base = manifest(
        "payments",
        &[(
            "create-charges",
            "charges.create",
            resource("svc", "acme", "charges"),
            vec![
                Constraint::max_request_bytes(1_000).unwrap(),
                Constraint::max_response_bytes(2_000).unwrap(),
            ],
        )],
    );
    // Rising limit: widening.
    let relaxed = manifest(
        "payments",
        &[(
            "create-charges",
            "charges.create",
            resource("svc", "acme", "charges"),
            vec![
                Constraint::max_request_bytes(5_000).unwrap(),
                Constraint::max_response_bytes(2_000).unwrap(),
            ],
        )],
    );
    let diff = RevisionDiff::between(&base, &relaxed).expect("same");
    let AuthorityChange::Modified {
        constraints,
        retargets,
        ..
    } = &diff.entries()[0]
    else {
        panic!("expected modified, got {:?}", diff.entries()[0]);
    };
    assert!(retargets.is_empty());
    assert_eq!(constraints.len(), 1);
    assert_eq!(constraints[0].kind(), "max_request_bytes");
    assert_eq!(
        (constraints[0].previous(), constraints[0].current()),
        (1_000, 5_000)
    );
    assert_eq!(constraints[0].direction(), ChangeDirection::Widening);
    assert_eq!(diff.counts().widenings, 1);

    // Falling limit: tightening.
    let tightened = manifest(
        "payments",
        &[(
            "create-charges",
            "charges.create",
            resource("svc", "acme", "charges"),
            vec![
                Constraint::max_request_bytes(50).unwrap(),
                Constraint::max_response_bytes(2_000).unwrap(),
            ],
        )],
    );
    let diff = RevisionDiff::between(&base, &tightened).expect("same");
    let AuthorityChange::Modified { constraints, .. } = &diff.entries()[0] else {
        panic!("expected modified");
    };
    assert_eq!(constraints[0].direction(), ChangeDirection::Tightening);

    // Constraint withdrawn entirely: wider than any finite limit.
    let unlimited = manifest(
        "payments",
        &[(
            "create-charges",
            "charges.create",
            resource("svc", "acme", "charges"),
            vec![Constraint::max_response_bytes(2_000).unwrap()],
        )],
    );
    let diff = RevisionDiff::between(&base, &unlimited).expect("same");
    let AuthorityChange::Modified { constraints, .. } = &diff.entries()[0] else {
        panic!("expected modified");
    };
    assert_eq!(constraints[0].kind(), "max_request_bytes");
    assert_eq!(constraints[0].previous(), 1_000);
    assert_eq!(constraints[0].current(), 0, "withdrawn limits read as 0");
    assert_eq!(constraints[0].direction(), ChangeDirection::Widening);

    // Constraint newly imposed: tightening.
    let diff = RevisionDiff::between(&unlimited, &base).expect("same");
    let AuthorityChange::Modified { constraints, .. } = &diff.entries()[0] else {
        panic!("expected modified");
    };
    assert_eq!(constraints[0].previous(), 0);
    assert_eq!(constraints[0].current(), 1_000);
    assert_eq!(constraints[0].direction(), ChangeDirection::Tightening);
}

// ---------------------------------------------------------------------------
// Provider retargeting — surfaced, unordered, never a no-op.
// ---------------------------------------------------------------------------

fn label_field(label: &str) -> &'static str {
    match label {
        "namespace" => Retarget::NAMESPACE,
        "owner" => Retarget::OWNER,
        "name" => Retarget::NAME,
        other => panic!("unknown retarget label {other}"),
    }
}

#[test]
fn provider_retargeting_is_visible_unordered_and_refuses_to_hide() {
    let earlier = manifest(
        "payments",
        &[(
            "create-charges",
            "charges.create",
            resource("stripe", "acme", "charges"),
            vec![Constraint::max_request_bytes(1_000).unwrap()],
        )],
    );
    // Same limits, different provider mapping: namespace, owner, name.
    for (label, later) in [
        (
            "namespace",
            manifest(
                "payments",
                &[(
                    "create-charges",
                    "charges.create",
                    resource("adyen", "acme", "charges"),
                    vec![Constraint::max_request_bytes(1_000).unwrap()],
                )],
            ),
        ),
        (
            "owner",
            manifest(
                "payments",
                &[(
                    "create-charges",
                    "charges.create",
                    resource("stripe", "acme-eu", "charges"),
                    vec![Constraint::max_request_bytes(1_000).unwrap()],
                )],
            ),
        ),
        (
            "name",
            manifest(
                "payments",
                &[(
                    "create-charges",
                    "charges.create",
                    resource("stripe", "acme", "payment_intents"),
                    vec![Constraint::max_request_bytes(1_000).unwrap()],
                )],
            ),
        ),
    ] {
        let diff = RevisionDiff::between(&earlier, &later).expect("same");
        let counts = diff.counts();
        assert_eq!(
            counts.visible_changes(),
            1,
            "{label} retarget must be visible"
        );
        assert_eq!(counts.unordered, 1, "{label} retarget must be unordered");
        let AuthorityChange::Modified {
            retargets,
            constraints,
            ..
        } = &diff.entries()[0]
        else {
            panic!("{label}: expected modified, got {:?}", diff.entries()[0]);
        };
        for retarget in retargets {
            assert_eq!(retarget.field(), label_field(label));
            assert_eq!(Retarget::direction(), ChangeDirection::Unordered);
        }
        assert!(
            constraints.is_empty(),
            "{label}: limits are byte-equal, no constraint delta may be invented"
        );
    }
    // A retarget plus a relaxed limit reports both deltas, each with its
    // own direction — the widening cannot be laundered into the retarget
    // or vice versa.
    let combined = manifest(
        "payments",
        &[(
            "create-charges",
            "charges.create",
            resource("adyen", "acme", "payment_intents"),
            vec![Constraint::max_request_bytes(9_999).unwrap()],
        )],
    );
    let diff = RevisionDiff::between(&earlier, &combined).expect("same");
    let AuthorityChange::Modified {
        retargets,
        constraints,
        ..
    } = &diff.entries()[0]
    else {
        panic!("expected modified");
    };
    assert_eq!(retargets.len(), 2);
    assert_eq!(constraints.len(), 1);
    assert_eq!(constraints[0].direction(), ChangeDirection::Widening);
}

// ---------------------------------------------------------------------------
// Operation exchanges (fresh-review F1): the stealthiest widening shape is
// first-class — never an unexplained modified entry.
// ---------------------------------------------------------------------------

#[test]
fn operation_exchange_on_a_retained_name_is_first_class_and_unordered() {
    let earlier = manifest(
        "payments",
        &[(
            "create-charges",
            "charges.create",
            resource("stripe", "acme", "charges"),
            vec![Constraint::max_request_bytes(1_000).unwrap()],
        )],
    );
    // Same name, resource and limits; only the operation changes from a
    // narrow create to a sweeping refund-all shape.
    let later = manifest(
        "payments",
        &[(
            "create-charges",
            "charges.admin.refund_all",
            resource("stripe", "acme", "charges"),
            vec![Constraint::max_request_bytes(1_000).unwrap()],
        )],
    );
    let diff = RevisionDiff::between(&earlier, &later).expect("same");
    let counts = diff.counts();
    assert_eq!(counts.visible_changes(), 1);
    assert_eq!(counts.unordered, 1);
    assert_eq!((counts.widenings, counts.tightenings), (0, 0));
    let AuthorityChange::Modified {
        operations,
        retargets,
        constraints,
        ..
    } = &diff.entries()[0]
    else {
        panic!("expected modified, got {:?}", diff.entries()[0]);
    };
    // Both sides of the exchange are shown verbatim; nothing is guessed
    // about which is "more powerful".
    assert_eq!(operations.len(), 1);
    assert_eq!(operations[0].previous(), "charges.create");
    assert_eq!(operations[0].current(), "charges.admin.refund_all");
    assert_eq!(OperationChange::direction(), ChangeDirection::Unordered);
    assert!(retargets.is_empty());
    assert!(constraints.is_empty());
    // A combined exchange keeps every delta independent.
    let both = manifest(
        "payments",
        &[(
            "create-charges",
            "charges.admin.refund_all",
            resource("adyen", "acme", "payment_intents"),
            vec![Constraint::max_request_bytes(9_999).unwrap()],
        )],
    );
    let diff = RevisionDiff::between(&earlier, &both).expect("same");
    let AuthorityChange::Modified {
        operations,
        retargets,
        constraints,
        ..
    } = &diff.entries()[0]
    else {
        panic!("expected modified");
    };
    assert_eq!(operations.len(), 1);
    assert_eq!(retargets.len(), 2);
    assert_eq!(constraints.len(), 1);
    let counts = diff.counts();
    assert_eq!(counts.unordered, 3);
    assert_eq!(counts.widenings, 1);
}

// ---------------------------------------------------------------------------
// Unknown comparisons: renames and subject changes are not guessed.
// ---------------------------------------------------------------------------

#[test]
fn renames_are_not_equated_and_subject_changes_refuse() {
    // A rename must surface as removed+added, never as an "updated
    // capability": pairing names is the reviewer's judgment.
    let earlier = manifest(
        "payments",
        &[(
            "create-charge",
            "charges.create",
            resource("svc", "acme", "charges"),
            vec![],
        )],
    );
    let later = manifest(
        "payments",
        &[(
            "create-charges",
            "charges.create",
            resource("svc", "acme", "charges"),
            vec![],
        )],
    );
    // Canonical name order: "create-charge" sorts before "create-charges".
    assert_eq!(
        diff_shapes(&earlier, &later),
        [
            ("removed", "create-charge".to_owned()),
            ("added", "create-charges".to_owned()),
        ]
    );
    // Different subjects: the diff refuses rather than cross-comparing.
    let other_subject = manifest(
        "billing",
        &[(
            "create-charge",
            "charges.create",
            resource("svc", "acme", "charges"),
            vec![],
        )],
    );
    let error = RevisionDiff::between(&earlier, &other_subject).expect_err("must refuse");
    assert!(error.to_string().contains("different workloads"));
}

// ---------------------------------------------------------------------------
// No green default: equality is stated, counts are the only summary.
// ---------------------------------------------------------------------------

#[test]
fn byte_equal_revisions_state_unchanged_and_know_zero_means_exactly_that() {
    let caps = [(
        "create-charges",
        "charges.create",
        resource("svc", "acme", "charges"),
        vec![
            Constraint::max_request_bytes(1_000).unwrap(),
            Constraint::max_response_bytes(2_000).unwrap(),
        ],
    )];
    let earlier = manifest("payments", &caps);
    let later = manifest("payments", &caps);
    let diff = RevisionDiff::between(&earlier, &later).expect("same");
    assert_eq!(
        diff_shapes(&earlier, &later),
        [("unchanged", "create-charges".to_owned())]
    );
    let counts = diff.counts();
    assert_eq!(counts.visible_changes(), 0);
    assert_eq!(
        (
            counts.added,
            counts.removed,
            counts.modified,
            counts.unchanged
        ),
        (0, 0, 0, 1)
    );
    assert_eq!(
        (counts.widenings, counts.tightenings, counts.unordered),
        (0, 0, 0)
    );
    // Determinism: identical inputs produce identical entries.
    assert_eq!(diff, RevisionDiff::between(&earlier, &later).expect("same"));
}

// ---------------------------------------------------------------------------
// Redaction and capability ordering independence.
// ---------------------------------------------------------------------------

#[test]
fn capability_order_in_either_revision_does_not_change_the_diff() {
    let a = manifest(
        "payments",
        &[
            (
                "read-orders",
                "orders.read",
                resource("svc", "acme", "orders"),
                vec![],
            ),
            (
                "create-charges",
                "charges.create",
                resource("svc", "acme", "charges"),
                vec![],
            ),
        ],
    );
    let b = manifest(
        "payments",
        &[
            (
                "create-charges",
                "charges.create",
                resource("svc", "acme", "charges"),
                vec![],
            ),
            (
                "read-orders",
                "orders.read",
                resource("svc", "acme", "orders"),
                vec![],
            ),
        ],
    );
    let diff = RevisionDiff::between(&a, &b).expect("same");
    for change in diff.entries() {
        assert_eq!(change.label(), "unchanged", "for {}", change.name());
    }
    assert_eq!(diff.counts().visible_changes(), 0);
}
