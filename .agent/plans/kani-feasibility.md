# Kani feasibility spike plan

## Purpose

Issue #80 / work item **080**: a bounded verifier may strengthen a
critical check, but its ASSUMPTIONS and MAINTENANCE COST must be
demonstrated first. Prove a NAMED bounded property on a small module
with explicit assumptions, record blocking limitations; a WEAKENED
subset implementation must produce a counterexample; no whole-gateway
proof claim. INV-001/004/005/011/012/014. Blocker #79 closed.

## Decisions

- `tests/research/kani/`: the spike harness — a SMALL mirror module
  (`subset.rs`) reimplementing the #019 constraint arithmetic
  (MaxRequestBytes/MaxResponseBytes as upper bounds over present
  fields, the fail-closed absent-field rule), a KANI proof harness
  (`proof.rs`, guarded by a cargo feature so the main build never
  touches the kani crate), and a MIRROR Rust test that reproduces the
  same bounded domain exhaustively without Kani (the control).
- Kani is NOT added to the dependency graph (the lockfile policy):
  the harness ships as a standalone experiment with a documented
  invocation (`cargo kani` in the harness crate), declaring the
  toolchain assumption.
- The claimed-only property: for the bounded domain
  (request_bytes <= 2^8, limits <= 2^8), the mirror's admission
  decision EQUALS the reference semantics. The WEAKENED variant (a
  deliberately wrong `<` vs `<=`, or an absent-field auto-pass) MUST
  produce a counterexample — demonstrated by the exhaustive control.
- `docs/evidence/080.md` records the feasibility verdict: what holds,
  what the assumptions are, what the maintenance cost would be, and
  the blocking limitations (toolchain pinning, runtime cost, the
  022-corpus overlap) — no whole-gateway claim.
- `./scripts/check.sh` passes (the spike is out of the main build).

## Verification

`cargo test --locked --workspace --test issue_080 -- --nocapture`;
`./scripts/check.sh`; `just deps`. Host-only.

## Rollback

Remove tests/research/kani/ and the test suite.
