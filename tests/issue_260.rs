#![forbid(unsafe_code)]
//! Issue #260: replay the bounded GrantLifecycle model (tests/research/tla/
//! GrantLifecycle.tla with GrantLifecycleStrong.cfg: BUDGET_TOTAL = 2,
//! TOKENS = {t1, t2}, LEASE_TTL = 2, MAX_TICK = 4, MAX_RENEWALS = 1) against
//! the actual GrantRegistry, step by step. After every step the projected
//! model state's four invariants are checked (BudgetBounds, EpochNew,
//! CountMatchesSettled, NoResurrect) and the registry's own getters are
//! compared with the projection — any mismatch is a failed replay step
//! carrying operation, expected and actual outcome, epoch and the ledger
//! totals in its message. The weak-model renewal counterexample stays the
//! negative control: the strong registry refuses renew-after-revoke.
//! Offline only: no hardware, no guest, no hosted runner (INV-004, INV-014,
//! ADR-0001; the independent TLC lane remains tests/research's).

use std::collections::{BTreeMap, BTreeSet};

use sovereign::grant::{
    GrantError, GrantRegistry, GrantRequest, GrantRequestInput, ReservationInput, SpendOutcome,
};

// ---- the model constants (GrantLifecycleStrong.cfg) ----
const BUDGET_TOTAL: u64 = 2;
const LEASE_TTL: u64 = 2;
const MAX_TICK: u64 = 4;

const IDENTITY: &str = "eeddf1ceff6e6d41bba27de88f777ea49f37b2585cf67d95e5fd80f8b0888d94";
const ARTIFACT: &str = "artifact-sha256";
const POLICY: &str = "policy-sha256";
const SCHEMA: &str = "schema-sha256";
const ADAPTER: &str = "adapter-1.2.3";
const ACCOUNT: &str = "provider://account-a";
const CREDENTIAL: &str = "vault://secrets/payments";
const NODE: &str = "node-1";

const T1: &str = "t1";
const T2: &str = "t2";

/// Lease codes exactly as the model encodes them: none, settled, live
/// with an expiry tick.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Lease {
    None,
    Settled,
    Live(u64),
}

/// The projected state (the TLA variables) plus the epoch history the
/// Rust registry does not keep itself (EpochNew is projected).
#[derive(Clone, Debug)]
struct Model {
    epoch: u64,
    epoch_seen: BTreeSet<u64>,
    spent: u64,
    reserved: u64,
    revoked: bool,
    leases: BTreeMap<&'static str, Lease>,
    committed: BTreeSet<&'static str>,
    committed_total: u64,
}

impl Model {
    fn init() -> Self {
        Model {
            epoch: 1,
            epoch_seen: BTreeSet::new(),
            spent: 0,
            reserved: 0,
            revoked: false,
            leases: [(T1, Lease::None), (T2, Lease::None)].into(),
            committed: BTreeSet::new(),
            committed_total: 0,
        }
    }

    /// The four strong-model invariants; a violation names the state.
    fn invariants(&self) -> Result<(), String> {
        if self.spent + self.reserved > BUDGET_TOTAL {
            return Err(format!("BudgetBounds: {}+{}", self.spent, self.reserved));
        }
        if self.epoch != 0 && self.epoch_seen.contains(&self.epoch) {
            return Err(format!("EpochNew: epoch {} re-presented", self.epoch));
        }
        if self.committed_total != self.committed.len() as u64 {
            return Err(format!(
                "CountMatchesSettled: total {} vs set {:?}",
                self.committed_total, self.committed
            ));
        }
        if self.revoked && self.epoch != 0 {
            return Err(format!("NoResurrect: rev with epoch {}", self.epoch));
        }
        for lease in self.leases.values() {
            if let Lease::Live(other) = lease
                && *other > MAX_TICK + LEASE_TTL
            {
                return Err(format!("TypeOk lease expiry {other}"));
            }
        }
        Ok(())
    }
}

/// The failure record: one divergence with the step's full context.
struct Step {
    op: String,
    problems: Vec<String>,
}

struct Replay {
    registry: GrantRegistry,
    grant_id: u64,
    model: Model,
    tick: u64,
    trace: Vec<String>,
    failures: Vec<Step>,
}

fn token(value: &str) -> sovereign::grant::OperationToken {
    sovereign::grant::OperationToken::new(value).expect("valid token")
}

impl Replay {
    fn new() -> Self {
        let mut registry = GrantRegistry::new();
        let request = GrantRequest::new(GrantRequestInput {
            principal: "workload-a",
            artifact_digest: ARTIFACT,
            policy_digest: POLICY,
            schema_digest: SCHEMA,
            adapter: ADAPTER,
            provider_account: ACCOUNT,
            credential_reference: CREDENTIAL,
            node: NODE,
            replica_ceiling: 1,
            budget_total: BUDGET_TOTAL,
            identity_digest: IDENTITY,
        })
        .expect("valid request");
        let grant = registry.approve(request);
        let grant_id = grant.grant_id();
        let model_epoch = grant.epoch();
        let model = Model {
            epoch: model_epoch,
            ..Model::init()
        };
        Replay {
            registry,
            grant_id,
            model,
            tick: 0,
            trace: vec![format!("[init] epoch={model_epoch} budget={BUDGET_TOTAL}")],
            failures: Vec::new(),
        }
    }

    /// The per-step gate: registry getters must equal the projection and
    /// the projected invariants must hold.
    fn check(&mut self, op: &str, expected: &str) {
        let m = &self.model;
        let live = m
            .leases
            .values()
            .filter(|l| matches!(l, Lease::Live(_)))
            .count();
        match self.registry.grant(self.grant_id) {
            Err(_) => {
                // revoked: the getters are gone; the projection must agree
                self.trace.push(format!(
                    "{op} now={} expected={expected} epoch=0 spent={} reserved=0 \
                     leases=0{}",
                    self.tick,
                    m.spent,
                    if m.revoked { " ok" } else { " MISMATCH" }
                ));
                if !m.revoked {
                    self.failures.push(Step {
                        op: op.to_string(),
                        problems: vec!["registry revoked but projection not".to_string()],
                    });
                }
            }
            Ok(grant) => {
                let mut problems = Vec::new();
                if grant.epoch() != m.epoch {
                    problems.push(format!(
                        "epoch: registry {} vs model {}",
                        grant.epoch(),
                        m.epoch
                    ));
                }
                if grant.budget_spent() != m.spent {
                    problems.push(format!(
                        "spent: registry {} vs model {}",
                        grant.budget_spent(),
                        m.spent
                    ));
                }
                if grant.budget_reserved() != m.reserved {
                    problems.push(format!(
                        "reserved: registry {} vs model {}",
                        grant.budget_reserved(),
                        m.reserved
                    ));
                }
                if let Err(e) = m.invariants() {
                    problems.push(e);
                }
                self.trace.push(format!(
                    "{op} now={} expected={expected} epoch={} spent={} reserved={} \
                     leases={live}{}",
                    self.tick,
                    m.epoch,
                    m.spent,
                    m.reserved,
                    if problems.is_empty() {
                        " ok".to_string()
                    } else {
                        format!(" MISMATCH {problems:?}")
                    }
                ));
                if !problems.is_empty() {
                    self.failures.push(Step {
                        op: op.to_string(),
                        problems,
                    });
                }
            }
        }
    }

    /// Reserve one unit for a token under the current epoch; the repo's
    /// own totals update the projection on the success path, and a
    /// duplicate token answer is a stutter (the model has no such
    /// action; the totals must not move).
    fn reserve(&mut self, tok: &'static str) -> Result<SpendOutcome, GrantError> {
        let epoch = self.model.epoch;
        let attempt = self.registry.reserve(
            self.grant_id,
            &ReservationInput {
                epoch,
                node: NODE,
                token: &token(tok),
                amount: 1,
                now: self.tick,
                lease_ttl: LEASE_TTL,
            },
        );
        if let Ok(SpendOutcome::Reserved) = &attempt {
            self.model.reserved += 1;
            self.model
                .leases
                .insert(tok, Lease::Live(self.tick + LEASE_TTL));
        }
        attempt
    }
}

#[test]
fn budget_bounds_hold_over_the_reserved_and_spent_replay() {
    let mut r = Replay::new();
    r.check("init", "epoch=1, empty ledger, t1/t2 lease-none");

    // Reserve both tokens: reserved = 2 = BUDGET_TOTAL.
    assert_eq!(r.reserve(T1).unwrap(), SpendOutcome::Reserved);
    r.check("reserve t1", "reserved 1");
    assert_eq!(r.reserve(T2).unwrap(), SpendOutcome::Reserved);
    r.check("reserve t2", "reserved 2 = BUDGET_TOTAL");

    // The model cannot take a third unit (spent + reserved + 1 <= budget
    // fails): the registry enforces the same wall on the direct spend path.
    let over = r.registry.spend(r.grant_id, r.model.epoch, 1);
    assert!(
        over.is_err(),
        "the over-budget spend must deny, got {over:?}"
    );
    r.check("overbudget direct spend", "BudgetBounds -> deny");

    // Commit t1 within its lease: one settlement, reserved returns.
    let commit = r
        .registry
        .commit(r.grant_id, r.model.epoch, &token(T1), r.tick + 1);
    assert_eq!(commit, Ok(SpendOutcome::Committed));
    r.model.spent += 1;
    r.model.reserved -= 1;
    r.model.leases.insert(T1, Lease::Settled);
    r.model.committed.insert(T1);
    r.model.committed_total += 1;
    r.check("commit t1", "settled once");

    // A duplicate reserve of a settled token (Retry) leaves every total
    // unchanged: a stutter on both sides.
    let retry = r.registry.reserve(
        r.grant_id,
        &ReservationInput {
            epoch: r.model.epoch,
            node: NODE,
            token: &token(T1),
            amount: 1,
            now: r.tick + 1,
            lease_ttl: LEASE_TTL,
        },
    );
    assert_eq!(
        retry,
        Ok(SpendOutcome::Retry),
        "settled tokens never re-reserve"
    );
    r.check(
        "duplicate reserve of settled t1",
        "stutter, totals unchanged",
    );

    assert!(
        r.failures.is_empty(),
        "replay divergences: {:?}\ntrace:\n{}",
        r.failures
            .iter()
            .map(|s| (s.op.clone(), s.problems.clone()))
            .collect::<Vec<_>>(),
        r.trace.join("\n")
    );
    let trace_path = std::path::Path::new("target/issue260-trace.txt");
    std::fs::write(trace_path, r.trace.join("\n") + "\n").expect("trace written");
}

#[test]
fn expiry_returns_the_slot_and_murders_the_settlement() {
    let mut r = Replay::new();
    // t1 reserved at tick 0 expires at t0 + LEASE_TTL = 2.
    assert_eq!(r.reserve(T1).unwrap(), SpendOutcome::Reserved);
    r.check("reserve t1", "live to expiry 2");
    // Tick past expiry, then expire: reserved returns, t1 can never settle
    // (the model Commit precondition now <= the live expiry excludes 3 > 2).
    r.tick += 3;
    let expired = r.registry.expire_leases(r.grant_id, r.tick);
    assert_eq!(expired, 1, "t1's lease expires");
    r.model.reserved -= 1;
    r.model.leases.insert(T1, Lease::None);
    r.check("expire after tick 3", "reserved 0, t1 lease-none");

    let late = r
        .registry
        .commit(r.grant_id, r.model.epoch, &token(T1), r.tick);
    assert_ne!(
        late,
        Ok(SpendOutcome::Committed),
        "a late commit never settles"
    );
    r.check("late commit t1", "denied (no lease live)");

    // t2 reserves under the SAME epoch afterwards: the lease surface is
    // per-token (the expiry killed only t1's lease).
    assert_eq!(r.reserve(T2).unwrap(), SpendOutcome::Reserved);
    r.check("reserve t2 (post-expiry)", "reserved 1");

    assert!(
        r.failures.is_empty(),
        "replay divergences: {:?}\ntrace:\n{}",
        r.failures
            .iter()
            .map(|s| (s.op.clone(), s.problems.clone()))
            .collect::<Vec<_>>(),
        r.trace.join("\n")
    );
    let trace_path = std::path::Path::new("target/issue260-expiry-trace.txt");
    std::fs::write(trace_path, r.trace.join("\n") + "\n").expect("trace written");
}

#[test]
fn renewal_and_revocation_follow_the_model_epochs() {
    let mut r = Replay::new();
    // Budget used to the bound, then ONE renewal: the fresh epoch zeroes
    // the ledger and advances the epoch beyond every seen value.
    assert_eq!(r.reserve(T1).unwrap(), SpendOutcome::Reserved);
    assert_eq!(r.reserve(T2).unwrap(), SpendOutcome::Reserved);
    r.check("reserve t1,t2", "reserved 2");

    let renewed = r.registry.renew(r.grant_id, BUDGET_TOTAL).unwrap();
    let prior_epoch = r.model.epoch;
    r.model.epoch = renewed.epoch();
    r.model.epoch_seen.insert(prior_epoch);
    r.model.spent = 0;
    r.model.reserved = 0;
    r.model.leases = [(T1, Lease::None), (T2, Lease::None)].into();
    r.check("renew", "fresh epoch, empty ledger");

    // The renewal bound (MAX_RENEWALS = 1) is a MODEL bound: the projection
    // stops the schedule here rather than exercising a second renewal —
    // an unmapped difference recorded in the evidence doc.

    // Fresh-epoch reserve (the same token set re-presents under the renewed
    // epoch) then a commit within the lease.
    assert_eq!(r.reserve(T1).unwrap(), SpendOutcome::Reserved);
    r.check("reserve t1 on the fresh epoch", "reserved 1");
    let commit = r
        .registry
        .commit(r.grant_id, r.model.epoch, &token(T1), r.tick + 1);
    assert_eq!(commit, Ok(SpendOutcome::Committed), "t1 settles post-renew");
    r.model.spent += 1;
    r.model.reserved -= 1;
    r.model.leases.insert(T1, Lease::Settled);
    r.model.committed.insert(T1);
    r.model.committed_total += 1;
    r.check("commit t1 on the fresh epoch", "settled once");

    // Terminal revocation: epoch 0 marker, reservations die, the
    // settlement history stays counted.
    r.registry.revoke(r.grant_id).expect("revoke");
    r.model.revoked = true;
    r.model.epoch = 0;
    r.model.reserved = 0;
    r.model.leases = [(T1, Lease::None), (T2, Lease::None)].into();
    r.check("revoke", "terminal: epoch 0 marker");

    // The weak-model control: a renewal on the revoked grant would rewind
    // the epoch and resurrect the ledger (the reviewed defect); the strong
    // registry REFUSES it.
    let resurrect = r.registry.renew(r.grant_id, BUDGET_TOTAL);
    assert!(
        matches!(resurrect, Err(GrantError::GrantRevoked)),
        "the strong registry must refuse renew-after-revoke, got {resurrect:?}"
    );
    r.check("renew after revoke", "negative control: refused");

    assert!(
        r.failures.is_empty(),
        "replay divergences: {:?}\ntrace:\n{}",
        r.failures
            .iter()
            .map(|s| (s.op.clone(), s.problems.clone()))
            .collect::<Vec<_>>(),
        r.trace.join("\n")
    );
    let trace_path = std::path::Path::new("target/issue260-lifecycle-trace.txt");
    std::fs::write(trace_path, r.trace.join("\n") + "\n").expect("trace written");
}
