# Authority primitives implementation plan

## Purpose

Implement GitHub issue #8 as a PR from current main. Provide typed authority data, not authorization or a manifest format. The user reviews the PR before a squash merge; the next issue starts from the resulting main commit.

## Context

The package currently has only a bootstrap CLI. INV-001, INV-004, INV-005, INV-011, INV-012 and INV-014 require explicit authority, failure without broadening, and honest evidence. ADR-0001 prefers composition; ADR-0004 keeps declaration distinct from approval and enforcement. Issue #7 is closed. No KVM or service is required for this change.

## Progress

- Inspected the live issue, dependency, existing code and security decisions.
- Created `issue-8-authority-primitives` from main `91c6336`.
- Observed the acceptance target fail before the library existed (E0433).
- Implemented the types and passed 11 acceptance tests, 4 compile-fail checks and 6 existing CLI tests. Formatting, Clippy and dependency checks passed.
- Fresh reviewer independently reran the acceptance/doc tests and reported no findings requiring changes.
- Open the PR and stop for user review; leave #8 open.

## Decisions

Use the existing package with a library module, without new crates or dependencies. Workload and Operation are distinct validated symbolic names. Resource is an explicit namespace/owner/name tuple, not a URL or path. Names are bounded, case-sensitive ASCII symbols; never trim, decode or case-fold hostile input. These internal labels do not replace SPIFFE or cloud resource identifiers.

Capability keeps its name, workload, operation, exact resource and all constraints. Start with positive per-invocation request/response byte limits. Reject repeated constraint kinds, including identical duplicates, rather than selecting or dropping one. Constraint order does not affect equality. Do not implement generic constraint parsing or a policy language.

Decision defaults to Deny but does not evaluate anything. EnforcementStrength describes the exact operation/resource, network-destination or upstream-role boundary with scoped values; it has no numeric order and makes no claim that the described mechanism is active. Claim/evidence states belong to #9.

## Discoveries

The original remote tracking ref was stale despite a fetch into FETCH_HEAD. An explicit fetch of main into origin/main established the current base before creating the branch.

## Implementation Plan

Add `src/lib.rs` and `src/authority.rs`; define the seven primitives with private validated fields and explicit errors. Add `tests/issue_008.rs` for public API behavior and rustdoc compile-fail cases for type separation/no assurance ordering. Update contributor workflow and current verification guidance without storing ticket bodies in the repository.

## Verification

Observe `cargo test --locked --workspace --test issue_008 -- --nocapture` fail before implementation. Then run that target, rustdoc tests, `just check` and `just deps`. Cover invalid names/ambiguous resources, namespace/owner differences, case sensitivity, reordered constraints, conflicting duplicates, changed limits, no dropped constraints and default deny. Record counts and review findings in `docs/evidence/008.md`.

## Security Impact

Construction represents a declaration only: it neither establishes host identity nor grants authority. Equality is structural identity with order-independent conjunction constraints, not a subset check or proof of equivalent upstream behavior. Unsupported URI/path/wildcard syntax is rejected; future connector mappings need their own design and tests. No provider or guest transport is introduced.

## Rollback

Revert the library/tests/documentation change. There is no persistent runtime state, external operation or policy admission to roll back. Preserve GitHub issue status until the PR is merged or explicitly blocked.

## Outcome

Implementation and fresh review are complete at the declaration/API level; evidence is in `docs/evidence/008.md`. Open a PR from this branch and stop for the user's review. Do not merge or start #9 in this context.
