# Breach Atlas — existing-system audit (M0)

Status: M0 review of the repository state at `main` = `a0c4bef`
(Pin HTTP/1.1 for tunnel round-trips and operator recipes, #205).
Audit scope, method and labels follow SOPER 16 step 1. Every capability
below is labeled with the six-value scheme and cites the exact source
path plus the evidence document that pins it. Nothing here is repeated
from README claims without its supporting evidence file.

What the audit is for: choosing which existing mechanisms the Breach
Atlas runner reuses (DO NOT rebuild), which are claimed but not
independently exercised, and which are missing entirely.

## Labels

| Label | Meaning used here |
|---|---|
| EXERCISED | Implemented and independently exercised: a CI job or a recorded KVM run on hosted Linux x86_64 executed it and the evidence doc records the result. |
| HOST-TESTED | Implemented with an automated test, but only on hosts without `/dev/kvm` (development or CI test leg without guest execution). |
| AWAITING-KVM | Implemented, with an honest pending status recorded, but never executed on the hardware it claims to measure. |
| INTERFACE-ONLY | The semantics/policy exist as interfaces, types or reference documents; no executing artifact. |
| MISSING | Nothing implements it. |
| BROKEN | Exists but the evidence shows it does not do what it claims. |
| UNKNOWN | Could not be determined from recorded evidence. |

## Reusable substrate (high confidence, directly reused by the Atlas)

| Capability | Label | Source | Evidence |
|---|---|---|---|
| Firecracker jailed-guest launch/cleanup controller | EXERCISED | `tests/kvm/issue_010.py`, `scripts/kvm/prepare.py`, pins in `tests/kvm/artifacts.json` | `docs/evidence/010.md`; hosted-KVM CI job green (run 47492644500, workflow_dispatch 2026-12-05, verified via `gh run view` 2026-12-07) |
| Real guest boot on disposable GitHub-hosted Ubuntu runners | EXERCISED | `.github/workflows/ci.yml` (required KVM job, non-PR events); `tests/kvm/demo_live.py` boots the #10–#18/#62 fixture stack via `workflow_dispatch` | `docs/verification.md` "a real KVM_CREATE_VM and jailed guest boot were observed on ubuntu-24.04"; `.agent/NEXT.md` run 47492644500 |
| vsock transport + versioned protocol | EXERCISED (KVM), HOST-TESTED elsewhere | `crates/transport`, `crates/protocol`, `crates/guest-bridge` | `docs/evidence/011.md` (six scenarios, thirteen guest lifetimes) |
| Minimal ext4 root, byte-reproducible, single-file inventory | EXERCISED | `crates/guest-image/src/recipe.rs`, `scripts/kvm/prepare_image.py` | `docs/evidence/012.md`; write-back rejection pinned before/after VMM stop |
| Default-deny gateway with immutable approved policy | EXERCISED | `crates/transport` gateway authorization/dispatch; `scripts/kvm/prepare_gateway.py` | `docs/evidence/014.md` (four scenarios, nine guest lifetimes, zero upstream connections under denial) |
| Bounded local HTTP ingress, hostile-probe rejection | EXERCISED | ingress routing in `crates/transport`; `scripts/kvm/prepare_ingress.py` | `docs/evidence/015.md` (three scenarios, seven guest lifetimes) |
| Exact one-operation outbound with per-gateway strace accounting | EXERCISED | `tests/kvm/issue_016.py` | `docs/evidence/016.md` (six guest lifetimes, exactly the approved connect calls observed) |
| Deliberately vulnerable local PHP RCE fixture (positive control + patched negative control) | EXERCISED | `tests/kvm/php/`, `scripts/kvm/prepare_rce.py`, `tests/kvm/issue_017.py`, plan `.agent/plans/php-rce-fixture.md` | `docs/evidence/017.md` (three scenarios, six guest lifetimes, RCE sentinel recorded) |
| Post-RCE containment gauntlet (genuine exploit → 26 named denial probes) | EXERCISED | `tests/kvm/issue_018.py` | `docs/evidence/018.md` (7 real guest lifetimes); live containment window additionally driven by `tests/kvm/demo_live.py::gauntlet` |
| Atomic workload replacement, instance age bounds, persistence adversarial checks, revocation/grant-budget | EXERCISED | `tests/kvm/issue_045.py` / `046` / `047` / `048`, `issue_062.py` (consolidated) | `docs/evidence/` per issue; hosted-KVM round verified green in run 47492644500 (`.agent/NEXT.md`) |
| Composition-benchmark discipline harness (anti-gaming kernels, identical-authority precondition) | HOST-TESTED (self-check), AWAITING-KVM (measurement) | `scripts/benchmark_083.py`, `tests/issue_083.rs` | `docs/evidence/083.md`: `--self-check 12/12 OK` recorded on this repo's hosts; the hardware leg records `PREREQUISITES-WIRED`, never a number. Issue #84 closed with numbers UNKNOWN |
| Evidence taxonomy and honest-status vocabulary (DECLARED/UNKNOWN/DEGRADED vs tested) | EXERCISED (as tests) | `docs/verification.md` table, `docs/evidence/084.md` aggregator | attack-matrix rows AT-001..AT-020 linked to actual suites in `docs/evidence/084.md` |

## Claimed-but-unproven or absent (this is where Breach Atlas work sits)

| Requirement | Label | Notes |
|---|---|---|
| General-purpose vulnerable application inside the guest | MISSING | The only attack surface ever exercised is the local PHP RCE fixture (single trivial PHP page). No path exists to import a pinned historical vulnerable application (Vulhub is docker-compose; the guest is a BusyBox-only root with strict single-file inventory). This is the Gate 1 blocker — see `RUNTIME_COMPATIBILITY.md`. |
| Conventional-deployment baseline (profile A) | MISSING | Nothing in the repo runs a plain un-enforced deployment of a workload for comparison. |
| Existing-tools secure composition (profile B) as a measured artifact | AWAITING-KVM | The #083 harness declares the composition-baseline wiring under identical authority, but no measurement leg has ever been executed; `docs/evidence/083.md` records the numbers as UNKNOWN. |
| Post-exploitation effect measurements beyond the 26-probe gauntlet | MISSING | The AT-001..AT-020 matrix covers container-boundary classes. Effect taxonomy items like credential reflection, metadata reach, alternate protocols and tunneling of allowed channels are only partially represented (AT-004, AT-005, AT-006) and none is tied to a real CVE's post-exploit state rather than a synthetic fixture. |
| Multi-service application topology in the guest | MISSING | Guest image recipe supports a single static application binary; no database or dependent-service modeling. |
| Historical CVE corpus, ledger and selection protocol | MISSING | Issue #84/#083 defines zero scenarios; the PHP fixture was never tied to a CVE ID. |
| Evidence bundle artifact per experiment | MISSING | KVM runs keep CI artifacts (7-day retention, machine-readable report), but no integrity-bound per-experiment bundle per section 10 of the mandate exists. |
| Public read-only result site | MISSING | `demo_live.py` exposes a CONTAINED EXECUTING demo window (curl recipes for the RCE/persistence/bypass probes) over a Cloudflare quick tunnel — review finding: it is NOT read-only and is not a benchmark publication channel; the Atlas publication channel does not exist yet and must be read-only. |

## Corrections to prior claims (negative findings)

- `docs/evidence/083.md` itself is the correction: the #083 bootstrap story
  ("run `just benchmark`") produced no measurements anywhere; the harness
  refuses with named prerequisites and the evidence doc says so. Keep that
  discipline: the Atlas reports must do the same.
- The PHP fixture is evidence for ONE application class. Per SS-3
  (`SCENARIO_SELECTION.md`) it must not be counted as a CVE scenario.

## Audit limits

Labels reflect recorded evidence at audit time; a hosted-KVM dispatch after
this date can move a row from HOST-TESTED to EXERCISED — update by run ID,
never silently. macOS development hosts (this workspace) cannot run any KVM
leg; nothing here was re-executed, this audit reads recorded evidence.
