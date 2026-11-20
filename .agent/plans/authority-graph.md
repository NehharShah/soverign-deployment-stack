# Manifest-to-authority graph plan

## Purpose

Implement issue #20 (M2 — Declarative Authority) from main `b52d585` after PR #106
merged: normalize a parsed version-1 manifest into one canonical semantic
representation, the authority graph, for later policy compilation and comparison
(issues 021+). Invariants exercised: INV-004 (the graph is explicit declared
authority, nothing more), INV-005 (normalization has no failure path that silently
broadens; deduplication is structural, never hash-based), INV-011/012 (equivalent
input canonicalises; a collision or dropped constraint can never widen reachable
authority), INV-014 (a graph is a DECLARED representation, not evaluation, admission
or enforcement). ADR-0001/0004.

## Context

Blocker #19 is closed. `src/manifest.rs` provides the strict parser producing
`Manifest { version, workload, capabilities }` composed from the #8 primitives.
`Capability` already canonicalises constraint order by kind and rejects duplicate
kinds within one capability. Identifier case-sensitivity is preserved by the #8 rules
and must remain un-normalised. No evaluator exists yet; comparison here is structural.

## Decisions

- The graph is the canonical set of declared authority **edges** for the single
  workload: each edge is (operation, resource, constraints) — one operation on one
  resource under that capability's exact conjunctive constraint set. V1 manifests
  are flat, so the "graph" is a workload-anchored sorted edge set; richer topology
  arrives with future schema versions, not invented now (ARCHITECTURE: no general
  policy language).
- Capability **names are syntax, not authority** ("knowing a name grants nothing",
  #8): they are not part of the graph. Two manifests that differ only in capability
  names or ordering normalize to identical graphs — that is what comparison needs.
- Equivalence and collision handling, fail-closed (INV-005/011/012):
  - Entries are sorted by (operation, resource namespace, owner, name, constraints)
    and deduplicated by **full structural equality** only — never by a hash or a
    partial key. A hash collision merging distinct authorities is structurally
    impossible in this design.
  - Two capabilities with the same operation and resource but **different
    constraints keep both entries**. Merging, intersecting or overwriting them could
    widen reachable authority; the graph never synthesises an entry that no
    capability declared.
  - Exact duplicates collapse to one entry: identical authority, no widening, and
    comparison still works.
- Constraints are preserved exactly: kind and limit, already canonicalised in order
  by the #8 constructor. Case-differing identifiers stay distinct entries (the #8
  "never normalised" rule); nothing is lowercased, trimmed or unicode-normalised.
- The transformation is **infallible**: the manifest parser already rejected every
  invalid shape, and normalization has no error path that could degrade into
  acceptance. Fields stay private; graphs are constructible only from a parsed
  manifest (compile-fail doctest), so no graph exists that did not come from a
  fully validated document.
- Non-widening/non-narrowing is testable today as a declaration-level invariant:
  every graph entry equals some manifest capability's (operation, resource,
  constraints), and every capability is represented by an equal entry. The tests
  assert exactly this reconstruction.

## Progress

Branched `issue-20-authority-graph` from `origin/main` at `b52d585`. Read the issue,
ADR-0001/0004, `src/manifest.rs` and `src/authority.rs`. Implemented `src/graph.rs`
(`AuthorityGraph`, private `Entry`, structural sort and dedup, compile-fail doctests)
and the 11-test suite `tests/issue_020.rs`; wired `just test-integration`,
verification counts (52 Unix/51 other integration; 14 compile-fail doc-tests),
`docs/evidence/020.md` and `NEXT.md`. Local `just check` green; the required command
passes 11/11.

## Discoveries

Rust's `sort_unstable_by_key` cannot accept a key function whose return type borrows
the element, so canonical ordering uses a direct comparator over the concrete key
type. Two test-authoring defects were caught by the suite before commit: a wrong
lexicographic-order assumption (payment.capture sorts before payment.create) and a
kind-swap test change that produced an invalid duplicate constraint in one capability.

## Implementation Plan

1. `src/graph.rs`: `AuthorityGraph { workload, entries }` and `Entry { operation,
   resource, constraints }` with private fields, structural sort and dedup, accessors,
   compile-fail doctests; `Manifest::normalize()` (or `AuthorityGraph::of`) — choose
   the free constructor to keep `Manifest` a pure document type. Wire into lib.rs.
2. `tests/issue_020.rs`: canonical ordering, reordering/name equivalence, distinctness
   for every semantic difference, case sensitivity, no lossy merge for shared
   operation+resource, duplicate collapse, exact constraint preservation, the
   reconstruction (no widening/narrowing) check, determinism, empty graph.
3. Wire `just test-integration` with `--test issue_020`; verification counts;
   `docs/evidence/020.md` with executed counts from the required command
   `cargo test --locked --workspace --test issue_020 -- --nocapture`; update `NEXT.md`.

## Verification

`just check` (fmt, Clippy `-D warnings`, all tests, doc-tests with warnings denied)
and the required command — host-only Rust, no KVM, hardware or network is needed or
claimed. Any silent constraint drop, entry synthesis or nondeterministic order is a
FAILED check, never a warning.

## Security Impact

Declaration normalization only. No evaluation, admission, credential, network or
runtime authority is added. The risk is a future compiler treating graph equality as
policy containment; docs state that comparison here is structural equality of
declarations, not a containment proof (ADR-0004, INV-011 obligations stay on later
issues).

## Rollback

No persistent state or runtime effect; reverting the commit removes the graph.

## Outcome

Implemented, reviewed and executed. Local and CI runs are green (PR #107 run
44667323076 plus the post-review run): the required command passes 12/12, `just
check` green including 14 doc-tests, integration filter 53 tests on Unix (52 on other
platforms). The review pass hardened the suite: constraint values are now proven to
participate in canonical order (verified by deliberately dropping them from the
comparator and watching the new test fail), constraint ordering reuses the authority
module's own pub(crate) kind numbering instead of mirrored discriminants, the v1
single-workload assumption is pinned by an explicit check, distinctness coverage
includes namespace, resource name and case-differing resource components, and the
reconstruction invariant now runs on three fixtures. Graphs remain DECLARED authority
only: comparison is structural equality of declarations, never containment,
evaluation or admission (INV-014). PR #107 awaits user review and squash merge; keep
issue #20 open until then.
