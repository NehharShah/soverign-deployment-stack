#![forbid(unsafe_code)]
//! Acceptance tests for issue #59: scoped status/logs/destroy — an
//! operator sees the exact instance/generation, destroys only the
//! selected deployment, and reads redacted logs; cross-tenant
//! identifier confusion, ANSI log injection and stale destroy targets
//! do not broaden access.

use sovereign::lifecycle::{InstanceState, Lifecycle, LifecycleError, REDACTED};

fn credentials() -> Vec<String> {
    vec!["vault://secrets/payments".to_owned()]
}

// ---------------------------------------------------------------------------
// Scoped status: the exact instance/generation, and nothing outside.
// ---------------------------------------------------------------------------

#[test]
fn status_shows_the_exact_instance_and_generation() {
    let mut lifecycle = Lifecycle::new();
    let (workload_a, instance_a) = lifecycle.spawn("payments", &credentials()).expect("spawn");
    let (workload_b, instance_b) = lifecycle.spawn("analytics", &[]).expect("spawn");
    assert_ne!(instance_a, instance_b);
    // The op-side view: the exact card, the exact generation.
    let (generation, state) = lifecycle
        .status("payments", &workload_a, instance_a)
        .expect("status");
    assert_eq!(generation, 1);
    assert_eq!(state, &InstanceState::Running);
    // A replacement (a new card for the same workload) moves to the
    // next generation.
    let (workload_a2, instance_a2) = lifecycle.spawn("payments", &[]).expect("respawn");
    assert_eq!(workload_a2, workload_a);
    assert_ne!(instance_a2, instance_a);
    let (gen_new, _) = lifecycle
        .status("payments", &workload_a, instance_a2)
        .expect("status");
    assert_eq!(gen_new, 2);
    // The OLD instance is still itself — the selection is exact.
    let (gen_old, _) = lifecycle
        .status("payments", &workload_a, instance_a)
        .expect("status");
    assert_eq!(gen_old, 1);
    assert_ne!(workload_a2, workload_b);
}

#[test]
fn cross_tenant_identifier_confusion_leaks_neither_existence_nor_content() {
    let mut lifecycle = Lifecycle::new();
    let (instance_workload, instance_id) =
        lifecycle.spawn("payments", &credentials()).expect("spawn");
    // A DIFFERENT workload presenting "payments"'s instance id gets the
    // same unknown class as a missing id — no existence leak, no
    // content path.
    assert_eq!(
        lifecycle.status("analytics", &instance_workload, instance_id),
        Err(LifecycleError::UnknownInstance),
    );
    assert_eq!(
        lifecycle.logs("analytics", &instance_workload, instance_id),
        Err(LifecycleError::UnknownInstance),
    );
    assert_eq!(
        lifecycle.destroy("analytics", &instance_workload, instance_id),
        Err(LifecycleError::UnknownInstance),
    );
    assert_eq!(
        lifecycle.live_count(),
        1,
        "nothing was destroyed across tenancy"
    );
    // And a plain missing id gets the same class (no oracle between
    // "exists elsewhere" and "does not exist").
    assert_eq!(
        lifecycle.status("analytics", "analytics", 999),
        Err(LifecycleError::UnknownInstance),
    );
}

// ---------------------------------------------------------------------------
// Logs: bounded storage, ANSI injection refused, credentials redacted.
// ---------------------------------------------------------------------------

#[test]
fn logs_render_redacted_and_injection_denies_at_storage() {
    let mut lifecycle = Lifecycle::new();
    let (workload, instance) = lifecycle.spawn("payments", &credentials()).expect("spawn");
    lifecycle
        .record_logs(
            "payments",
            &workload,
            instance,
            &[
                "listening on :8080".to_owned(),
                "connecting with vault://secrets/payments".to_owned(),
                "upstream https://api.acme.example/v1 ok".to_owned(),
            ],
        )
        .expect("record logs");
    let rendered = lifecycle
        .logs("payments", &workload, instance)
        .expect("logs");
    assert_eq!(rendered.len(), 3);
    // The credential reference NEVER survives rendering.
    assert!(rendered.contains(&format!("connecting with {REDACTED}")));
    assert!(rendered.iter().all(|line| !line.contains("vault://")));
    // Log storage refuses control bytes — an ANSI escape (0x1B) cannot
    // sleep in storage, so terminal injection is impossible.
    let ansi_line = String::from("status \u{1b}[31mred\u{1b}[0m");
    assert_eq!(
        lifecycle.record_logs("payments", &workload, instance, &[ansi_line]),
        Err(LifecycleError::MalformedLog),
    );
    // Other control bytes refuse too (BEL, tab is 0x09 — refused by the
    // same predicate? tab is below 0x20, so yes).
    assert_eq!(
        lifecycle.record_logs("payments", &workload, instance, &["bell \u{7}".to_owned()]),
        Err(LifecycleError::MalformedLog),
    );
    // Overbound line refusal.
    assert_eq!(
        lifecycle.record_logs("payments", &workload, instance, &["x".repeat(513)]),
        Err(LifecycleError::MalformedLog),
    );
    // The line-count cap applies from the FIRST call (the fresh-review
    // HIGH — a single oversized batch on a fresh instance is exactly
    // the unbounded-storage shape the cap exists for).
    let oversized_batch: Vec<String> = (0..65).map(|index| format!("line {index:02}")).collect();
    let (workload_fresh, instance_fresh) = lifecycle.spawn("payments", &[]).expect("spawn fresh");
    assert_eq!(
        lifecycle.record_logs(
            "payments",
            &workload_fresh,
            instance_fresh,
            &oversized_batch
        ),
        Err(LifecycleError::MalformedLog),
    );
    // Exactly AT the cap (64) is accepted; one more line in a second
    // call refuses (cumulative).
    let at_cap: Vec<String> = (0..64).map(|index| format!("line {index:02}")).collect();
    lifecycle
        .record_logs("payments", &workload_fresh, instance_fresh, &at_cap)
        .expect("at cap");
    assert_eq!(
        lifecycle.record_logs(
            "payments",
            &workload_fresh,
            instance_fresh,
            &["one more".to_owned()]
        ),
        Err(LifecycleError::MalformedLog),
    );
    // The redaction marker is RESERVED: a stored line cannot forge a
    // redaction into the audit trail (the fresh-review LOW).
    assert_eq!(
        lifecycle.record_logs(
            "payments",
            &workload_fresh,
            instance_fresh,
            &["auth ok [redacted] trust me".to_owned()]
        ),
        Err(LifecycleError::MalformedLog),
    );
    // The other tenant cannot read the logs either.
    assert_eq!(
        lifecycle.logs("analytics", &workload, instance),
        Err(LifecycleError::UnknownInstance),
    );
}

// ---------------------------------------------------------------------------
// Destroy: exact target only; stale targets refuse.
// ---------------------------------------------------------------------------

#[test]
fn overlapping_credential_references_render_fully_redacted() {
    let mut lifecycle = Lifecycle::new();
    // A ref that is a STRICT PREFIX of another: blind in-order
    // replacement would redact the short one first and let the
    // longer ref's distinguishing suffix survive as "[redacted]/x"
    // (the fresh-review MEDIUM).
    let refs = vec!["vault://s".to_owned(), "vault://s/payroll".to_owned()];
    let (workload, instance) = lifecycle.spawn("payments", &refs).expect("spawn");
    lifecycle
        .record_logs(
            "payments",
            &workload,
            instance,
            &["using vault://s and vault://s/payroll done".to_owned()],
        )
        .expect("record");
    let rendered = lifecycle
        .logs("payments", &workload, instance)
        .expect("logs");
    assert_eq!(
        rendered[0],
        format!("using {REDACTED} and {REDACTED} done"),
        "the longer ref's suffix must not survive in any spawn order"
    );
    // The same refs in reverse spawn order render identically:
    // redaction is order-independent.
    let reversed = vec!["vault://s/payroll".to_owned(), "vault://s".to_owned()];
    let (workload_r, instance_r) = lifecycle.spawn("payments", &reversed).expect("spawn r");
    lifecycle
        .record_logs(
            "payments",
            &workload_r,
            instance_r,
            &["using vault://s and vault://s/payroll done".to_owned()],
        )
        .expect("record r");
    let rendered_r = lifecycle
        .logs("payments", &workload_r, instance_r)
        .expect("logs r");
    assert_eq!(rendered_r[0], rendered[0], "order-independent redaction");
}

#[test]
fn destroy_targets_exactly_one_instance_and_stale_targets_refuse() {
    let mut lifecycle = Lifecycle::new();
    let (workload, first) = lifecycle.spawn("payments", &[]).expect("spawn 1");
    let (_, second) = lifecycle.spawn("payments", &[]).expect("spawn 2");
    // Destroy EXACTLY the first card.
    let generation = lifecycle
        .destroy("payments", &workload, first)
        .expect("destroy");
    assert_eq!(generation, 1);
    assert_eq!(lifecycle.live_count(), 1);
    assert_eq!(lifecycle.record_count(), 2);
    // The destroyed card stays status-visible with an honest state.
    let (_, state) = lifecycle
        .status("payments", &workload, first)
        .expect("status");
    assert_eq!(state, &InstanceState::Destroyed);
    // Its logs remain scoped-readable (an audit trail, not amnesia).
    lifecycle
        .record_logs(
            "payments",
            &workload,
            first,
            &["pre-destroy line".to_owned()],
        )
        .expect("logs still recorded");
    let rendered = lifecycle.logs("payments", &workload, first).expect("logs");
    assert!(rendered.contains(&"pre-destroy line".to_owned()));
    // A STALE destroy target refuses: re-destroying the same card is a
    // stale targeting, not an idempotent no-op.
    assert_eq!(
        lifecycle.destroy("payments", &workload, first),
        Err(LifecycleError::StaleDestroyTarget),
    );
    // The second card was never touched by the first destroy.
    let (_, state2) = lifecycle
        .status("payments", &workload, second)
        .expect("status");
    assert_eq!(state2, &InstanceState::Running);
    // The logs of a destroyed instance are still governed: the same
    // bounds apply, and the credential redaction still holds.
    let (_, destroyed_with_secret) = lifecycle
        .spawn("payments", &credentials())
        .expect("spawn 3");
    lifecycle
        .destroy("payments", &workload, destroyed_with_secret)
        .expect("destroy 3");
    lifecycle
        .record_logs(
            "payments",
            &workload,
            destroyed_with_secret,
            &["token vault://secrets/payments used".to_owned()],
        )
        .expect("record");
    let rendered = lifecycle
        .logs("payments", &workload, destroyed_with_secret)
        .expect("logs");
    assert!(rendered.iter().all(|line| !line.contains("vault://")));
}

#[test]
fn a_stale_destroy_cannot_rescope_to_a_newer_generation() {
    let mut lifecycle = Lifecycle::new();
    let (workload, old) = lifecycle.spawn("payments", &[]).expect("spawn old");
    lifecycle
        .destroy("payments", &workload, old)
        .expect("destroy old");
    let (_, new) = lifecycle.spawn("payments", &[]).expect("spawn new");
    let (new_generation, _) = lifecycle
        .status("payments", &workload, new)
        .expect("status new");
    assert_eq!(new_generation, 2);
    // The stale destroy on the OLD card does not affect the new
    // generation in any way.
    assert_eq!(
        lifecycle.destroy("payments", &workload, old),
        Err(LifecycleError::StaleDestroyTarget),
    );
    let (_, state_new) = lifecycle
        .status("payments", &workload, new)
        .expect("status new");
    assert_eq!(state_new, &InstanceState::Running);
    // The new card destroys normally in its turn.
    lifecycle
        .destroy("payments", &workload, new)
        .expect("destroy new");
    assert_eq!(lifecycle.live_count(), 0);
}

// ---------------------------------------------------------------------------
// Structural strictness.
// ---------------------------------------------------------------------------

#[test]
fn malformed_surfaces_refuse() {
    let mut lifecycle = Lifecycle::new();
    assert_eq!(lifecycle.spawn("", &[]), Err(LifecycleError::Malformed));
    assert_eq!(
        lifecycle.spawn("bad\rworkload", &[]),
        Err(LifecycleError::Malformed)
    );
    assert_eq!(
        lifecycle.spawn("payments", &["literal without scheme".to_owned()]),
        Err(LifecycleError::Malformed),
        "a credential surface is printable-bounded, and a non-reference string is malformed"
    );
    // Over the credential-reference count.
    let many: Vec<String> = (0..9).map(|index| format!("vault://s/{index}")).collect();
    assert_eq!(
        lifecycle.spawn("payments", &many),
        Err(LifecycleError::Malformed)
    );
    // Recording logs to a foreign/absent instance denies in the scoped
    // class.
    let (workload, instance) = lifecycle.spawn("payments", &[]).expect("spawn");
    lifecycle.spawn("analytics", &[]).expect("spawn b");
    assert_eq!(
        lifecycle.record_logs("analytics", &workload, instance, &["hi".to_owned()]),
        Err(LifecycleError::UnknownInstance),
    );
    assert_eq!(
        lifecycle.record_logs("payments", &workload, 999, &["hi".to_owned()]),
        Err(LifecycleError::UnknownInstance),
    );
}
