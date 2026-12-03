# Attack-matrix aggregate harness plan

## Purpose

Issue #82 / work item **084**: link every attack-matrix row
(AT-001..AT-020 in docs/security/attack-matrix.md) to the suites that
actually execute it — real guest (KVM/firecracker), upstream and
host-side evidence — and automate the whole matrix behind one repeatable
command. INV-001/004/005/006/007/011/012/014. Blockers #18/#31/#34/
#37/#43/#47/#48/#77/#78/#79 all closed.

## Decisions

- `tests/kvm/issue_084.py`: the aggregator. It (1) parses the matrix
  table and verifies its structural contract (stable ids, well-formed
  INV/Issues columns), (2) resolves every row's cited work items to
  their actual suites (tests/issue_0NN.rs; tests/kvm/issue_0NN.py for
  the guest-executed rows) and their evidence docs, failing on any
  missing artifact, (3) enforces the honesty rules structurally — every
  KVM suite must declare absence-of-hardware-is-a-failure (no
  negative-by-missing-tool or skip paths), every row must carry at
  least one executable suite, evidence classes (guest-observed /
  host-side-verified / research-recorded) are assigned per row from
  what the suites actually are and asserted against their recorded
  methodologies, (4) on a KVM host (SOVEREIGN_KVM_TEST_HOST=1) runs the
  guest-backed suites via their documented invocations and assembles
  `target/kvm/issue084-report.json` with per-row executed counts,
  statuses and fixture digests, and (5) without hardware it FAILS the
  guest leg explicitly (never a skip) after completing the
  hardware-independent linkage verification.
- `tests/kvm/test_issue_084.py`: hardware-independent corpus tests for
  the aggregator's linkage/coverage logic (runs in the Linux check
  path; never counted as guest execution).
- `tests/issue_084.rs`: Rust-side pin of the matrix document contract
  the parser depends on (row set, column shape) so doc drift fails in
  the Rust CI too.
- `justfile`: `test-kvm` gains the 084 aggregator.
- No production change; the harness is the enforcement.

## Verification

Host-runnable here: `python3 tests/kvm/issue_084.py --host-checks` link
verification report (honest, hardware never counted); 
`python3 -m unittest tests/kvm/test_issue_084.py` locally;
`cargo test --locked --workspace --test issue_084`; `just check`.
KVM leg (`sudo env SOVEREIGN_KVM_TEST_HOST=1 unshare --net python3
tests/kvm/issue_084.py`): DECLARED wiring, UNKNOWN here (macOS, no
/dev/kvm; quota-blocked CI) — recorded honestly per the workspace
methodology.

## Rollback

Remove the harness, its corpus tests, the Rust pin and the doc rows.

## Review findings and their disposition

Fresh review (independent context, executed the harness and
hand-traced the import closure):

- **HIGH — phantom guest attribution**: the first guest model derived
  per-row entrypoints from a DOWNWARD import closure and its guard
  only fired on edge-less modules, so a citation could carry
  entrypoint code the leg never ran (verified live: 012/014 had no
  real driver; entries 46/62 never ran). RESOLVED by replacing the
  indirection with the DIRECT-RUN model: the leg executes every cited
  KVM suite itself (the accepted test-kvm recipe form under the
  stack's documented sudo wrapper); no attribution exists beyond what
  runs.
- **MEDIUM — skip-scan gap**: bare @...skip decorators passed the
  argument-requiring decorator regex. RESOLVED (bare + argument forms
  match); runtime-aliased dispatch is un-catchable statically and is
  DISCLOSED, not claimed covered.
- **MEDIUM — overclaims about the leg**: "every entrypoint via its
  documented invocation" retired with the entrypoint model; the leg's
  per-suite commands are recorded in the report; the failure path
  writes its fragment before raising.
- **LOW**: the duplicated artifact-read loop was ACTUALLY removed
  (the first disposition note claimed a removal that had not yet
  happened — corrected with the code change made first, per the
  AT-020 discipline); attack_inventory honors its root (fake trees get
  the strict declarations-only linkage model); the wrapper wording now
  attributes the sudo env SOVEREIGN_KVM_TEST_HOST=1 unshare --net form
  to THIS aggregator, noting it is stricter than some suites' own
  documented forms and fails closed.
