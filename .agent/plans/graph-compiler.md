# Authority-graph compiler plan

## Purpose

Implement issue #22 (M2 — Declarative Authority) from main `b1a0e0f` after PR #108
merged: compile the #20 authority graph into an effective policy whose decisions are
provably a subset of the declared authority (INV-011: Authority(compiled P) ⊆
Authority(P)), with an exact digest and fail-closed unsupported handling. Invariants:
INV-001/004/005/011/012/014. ADR-0004 (compiler obligation), ADR-0006 (engine
selection: Cedar 4.15.0, in-process in the trusted core — this issue adopts it).

## Context

Blocker #21 closed. `src/graph.rs` provides the canonical `AuthorityGraph` (sorted,
structurally deduplicated declared edges). ADR-0006 selected `cedar-policy` 4.15.0.
The #21 review surfaced that cedar's transitive tree includes an unmaintained-upstream
`chrono` (RUSTSEC-2026-0543) and four permissive-license exceptions; that review noted
the engine-integration issue "must not adopt an unmaintained transitive dependency
without its own review" — this plan makes that adoption an explicit, prominently
documented decision for the reviewer.

## Decisions

- **Engine dependency enters the trusted core now** (`cedar-policy = "4.15.0"` as a
  regular dependency of the root crate), per ADR-0006's in-process direction. The
  compiler verifies its own output by parsing it back (fail-closed emission, INV-005)
  and the subset harness evaluates decisions in-process. The supply-chain cost is
  surfaced, not hidden: the root `deny.toml` gains documented exceptions (license
  exceptions for the four permissive crates; `bans.skip` for cedar's transitive
  duplicate versions) and an advisories ignore for RUSTSEC-2026-0543 with the
  rationale below. This is THE decision the fresh reviewer must accept.
- **chrono rationale (unmaintained, transitive via cedar-policy):** the unmaintained
  state is an upstream property of the selected engine, not a Sovereign choice; the
  crate is reached only on the authorization evaluation path with no network or file
  IO surface; the alternative (no engine, or OPA whose obligations are larger) was
  rejected by ADR-0006's measured comparison. Accepted for this issue, explicitly
  listed in the PR body and evidence for review; upstream movement tracked.
- **Mapping (v1, exact by construction):** workload → `Workload::"<name>"`; operation →
  `Action::"<operation>"`; resource triple → `Resource::"<namespace>:<owner>:<name>"`
  (the `:` separator is unambiguous — the #8 identifier charset excludes it); each
  graph edge → one `permit` with exact `==` constraints on principal/action/resource.
  Constraints become a `when` conjunction: `max_request_bytes` →
  `context.request_bytes <= limit`, `max_response_bytes` → `context.response_bytes <=
  limit`. No constraints → no `when` clause (explicitly declared no-limits). The
  compiler also emits the Cedar JSON schema: per-action context attributes are
  optional unless every edge for that action constrains them (otherwise a request
  missing an optional attribute would be narrowed out of an unconstrained edge's
  authority). Policy ids are positional in the graph's canonical order (`edge-N`),
  which is deterministic.
- **Unsupported handling is structural, not a runtime branch:** the compiler matches
  exhaustively on the closed `Constraint` kind set; a future kind cannot be emitted
  without extending the match, and Rust fails the build otherwise. There is no
  runtime "skip the constraint" path to weaken (INV-005/011). The evidence states
  this honestly instead of shipping a dead error variant.
- **Digest:** exact SHA-256 over the emitted policy text and schema text with an
  unambiguous length-prefixed framing, reported as hex. Same graph ⇒ same digest;
  semantically equivalent manifests (the #20 equivalence) compile to identical
  digests, which becomes a test.
- **Subset verification (the acceptance heart):** the issue-022 harness builds a
  bounded request corpus (boundary values at each constraint limit and limit+1,
  wrong workload/action/resource, missing and extra context attributes) and for
  every request compares the compiled Cedar decision against a fail-closed reference
  implementation of the declared authority (the graph semantics: unknown context
  attributes deny; attributes required by an edge's constraints but absent deny).
  Hard gate: compiled-allow ⊆ source-allow on every request. The reference and the
  compiled engine are expected to agree everywhere on this corpus; divergences are
  recorded per request, and any compiled-allow where the source denies FAILS.
- **Counterexample (vacuity check):** a deliberately widened variant (a permit with
  the `when` constraint dropped, and one with the action equality replaced by an
  `in` set) must FAIL the subset gate. This proves the checker can catch widening,
  per the acceptance criterion.

## Progress

Branched `issue-22-graph-compiler` from `origin/main` at `b1a0e0f`. Read the issue,
ADR-0004/0006, `src/graph.rs`, `src/manifest.rs`, the #21 evidence and the cedar-eval
evaluator. Implemented `src/compile.rs` (emit, parse-back verification, union-fields
schema with per-action required-ness, length-prefixed digest, compile-fail doctest),
the 6-test acceptance suite `tests/issue_022.rs`, the engine dependency in the root
crate with all deny.toml exceptions documented, `just test-integration` wiring,
verification counts (59/58 integration, 15 doctests) and `docs/evidence/022.md`.
Local: required command 6/6, `just check` green, `just deps` green on all three
lockfiles.

## Discoveries

Two narrowing traps were caught by the exactness gate during development, both now
design rules: (1) an unconstrained edge's action must not declare a REQUIRED context
attribute (requests would be narrowed out of its authority), and (2) every action
must declare the UNION of context fields used anywhere in the graph — the gateway
sends one uniform context shape, so an empty-shape action rejects every request that
carries the field and narrows. The strict Cedar context validation that produced the
issue-021 backdoor finding is load-bearing here too: the compiled schema's strictness
is what makes unknown-attribute requests deny on both sides of the comparison. The
reference decision function had to implement the declared arithmetic exactly (an
upper limit includes negative values) or the subset check would misreport
disagreements; boundary corpus values include -1 for that reason. Cedar emits no
`in`-set widening and no wildcard EIDs, so the realistic widening counterexample had
to widen the schema alongside the policy — a consistent-but-wider artifact, which
the gate catches.

From the #109 review: schema required-ness was last-write-wins over same-operation
edges instead of the documented AND — caught only because the review added a mixed
two-edge fixture; the fix (only ever writing `false` after initialisation, so no
edge ordering can flip another edge's constraint) is mutation-verified: reverting
fails exactly the mixed-operation, schema-shape and subset tests. Same-operation
mixed actions also require GUARDED constraint access (`context has "f" && context.f
<= limit`): Cedar's strict validator rejects unguarded access to optional
attributes, and the guard is the exact semantics anyway (absent field denies the
constrained edge, the open sibling still allows). The response-bytes arm had no
corpus coverage — a flipped comparison there would have passed; both constraint
kinds now have boundary rows and their own widening counterexamples. The corpus is
58 requests, derived and asserted at runtime. On the supply chain, the reviewer's
deletion proposal for the chrono ignore was measured and refuted: cedar-policy
4.15.0 declares cedar-policy-core without default-features = false, so core's
defaults (datetime -> chrono) are unconditional downstream; default-features = false
is still set on the wrapper and the ignore records the measurement with revisit
conditions. bans.skip entries are version-scoped. cedar links psm/stacker (unsafe
stack probing) into host builds — third-party unsafe in the trusted link graph is a
recorded consequence for the unsafe-policy follow-up.

## Implementation Plan

1. `src/compile.rs`: `CompiledPolicy` (private fields, accessors for policies text,
   schema text, digest), `compile(&AuthorityGraph)`, exhaustive constraint matching,
   parse-back verification, digest framing. Compile-fail doctests for private
   construction. Wire into `lib.rs`.
2. Root `Cargo.toml` gains `cedar-policy`; root `deny.toml` gains the documented
   exceptions; regenerate the lockfile and record what the scan surfaces.
3. `tests/issue_022.rs`: determinism and digest exactness; equivalent-manifests
   equivalence; schema optionality correctness (mixed constrained/unconstrained
   edges); the bounded subset corpus with the fail-closed reference; the widened
   counterexamples failing the gate.
4. Wire `--test issue_022` into `just test-integration`; verification counts;
   `docs/evidence/022.md` with executed counts, the dependency findings and the
   subset table; `NEXT.md`.

## Verification

`just check`, `just deps` (three lockfiles, new root exceptions must be justified),
and the required command
`cargo test --locked --workspace --test issue_022 -- --nocapture` — host-only Rust,
no KVM, hardware or network claimed. Any compiled-allow outside the source, any
nondeterministic digest, or any acceptance of a widened counterexample is FAILED,
never a warning.

## Security Impact

This is the first trusted-core adoption of the selected engine and the first code
that produces an artifact intended to gate runtime authority (as a declaration —
nothing evaluates or admits at runtime in this issue). Widening would be the core
risk; the subset harness and the counterexample gate exist to catch it, and the
supply-chain surface growth is itself a security impact recorded for review.

## Rollback

Reverting the commit removes the compiler and the engine dependency from the core;
the lockfile returns to its prior state. No persistent state or runtime authority
exists.

## Outcome

Implemented, review-hardened and executed locally (7/7 on the required command over
the 58-request corpus; `just check` and `just deps` green). PR
[#109](https://github.com/NehharShah/soverign-deployment-stack/pull/109) awaits user
review and squash merge; keep issue #22 open until then. The compiler's subset
evidence is bounded-corpus plus structural, not a formal proof; nothing runs in the
gateway yet.
