# Authority matching and containment property tests plan

## Purpose

Issue #79 / work item **079**: hand-picked cases can miss wildcard
and constraint combinations that broaden compiled or matched
authority. Generate supported policies/resources and check
MONOTONICITY with shrinking counterexamples; a mutated
wildcard/default matcher must be detected; unknown constraints cannot
vanish. INV-001/004/005/011/012/014. Blockers #22/#43 closed.

## Decisions

- `tests/issue_079.rs`: NO new dependency — the #077 seeded
  deterministic generator produces arbitrary supported
  policies/resources/constraint sets and drives the property suite:
  1. CONSTRAINT MONOTONICITY: tightening any constraint (halving a
     limit) never admits a request the looser constraint admitted
     (host-side gate: `enforcement.rs`-equivalent evaluation via the
     compiled-policy decision path).
  2. EXACT-MATCH semantics: the matcher has no wildcard/default arm —
     a generated resource that differs in ANY component never
     authorizes; a case-insensitive/normalized matcher mutation is
     DETECTED (the corpus includes case-variants and separators that
     must deny).
  3. UNKNOWN CONSTRAINTS CANNOT VANISH: the parser+compile path
     refuses unknown constraint kinds (#019/#043 already) — property
     generation includes mutated kinds and asserts refusal with the
     named class.
  4. equality != containment: equal policies are equivalent; a
     strict-superset policy NEVER compares equal (the #018 rule) —
     generated supersets must never produce equal Capability sets.
- "Shrinking" is the deterministic minimal-counterexample search:
  on any property violation the generator bisects the counterexample
  (fewest components) and PANICS with it — reproducible by seed.
- No new dependency; seeded generation (INV-015).

## Verification

`cargo test --locked --workspace --test issue_079 -- --nocapture`;
`just check`; `just deps`. Host-only.

## Rollback

Remove the test file (no production change).
