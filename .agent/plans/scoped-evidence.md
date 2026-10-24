# Scoped evidence implementation plan

## Purpose

Implement issue #9 on a new branch from the squash merge of PR #94. Model scoped claims and evidence metadata without turning status labels into assurance scores or runtime authorization.

## Context

Base: main `20a772f`. Issue #8 is closed and is the only dependency. INV-001/004/005/011/012/014 and ADR-0001/0004 require honest, scoped evidence. The host and gateway remain trusted design assumptions. No runtime, evidence verifier or report command exists yet.

## Progress

- Confirmed the merge and closed dependency; created `issue-9-scoped-evidence` from updated origin/main.
- Removed the stale blocked label from GitHub issue #9.
- Defined the API and negative cases before implementation.
- Observed the acceptance target fail with E0432 before the module existed.
- Implemented the module; 12 acceptance tests, 29 full executable tests and 10 compile-fail doctests pass. Release tests, dependency checks and repository lint pass.
- Fresh adversarial reviewer independently verified the implementation and reported no actionable or HIGH/CRITICAL findings.

## Decisions

Use a dependency-free `evidence` module in the existing library. Nine distinct ClaimState variants have no ordering, boolean conversion or assurance aggregation. UNKNOWN is the default state, but no complete claim or evidence record has a default.

Require a validated ClaimScope for every claim: an exact subject description, named property, and conditions describing assumptions, configuration/version bindings and test/model bounds. These are bounded human-readable metadata, not trusted identities, a manifest schema or parsed policy selectors. Detailed context belongs in the referenced evidence report; construction cannot prove it is complete or accurate.

Evidence records require a producer description, opaque reference and recorded-at timestamp. References are retained exactly and never fetched. VERIFIED and PROVEN claims require evidence; other states may retain evidence without being promoted. All fields are private and immutable through the public API. Validation rejects empty, edge-whitespace, control-character and overlong text; errors never echo input values. No proof checker, freshness policy, signature verification, serialization or admission decision is added.

## Discoveries

The issue's metadata requirement is a structural minimum, not evidence authenticity. A caller can invent a scope or reference, so the API must explicitly describe its contents as assertions. Reports can retain multiple claims about a subject, with separate states and scopes; there is no single summary status.

## Implementation Plan

Add public API acceptance tests first and observe the missing-module failure. Implement the types, constructor validation, accessors and compile-fail examples. Update the active issue pointer, integration command and documentation. Obtain a fresh adversarial review as required by this high-risk issue. Push the new branch and open a PR; stop for user review.

## Verification

Run `cargo test --locked --workspace --test issue_009 -- --nocapture`, full `just check`, `just deps`, repository lint and release tests. Cover all nine states, missing evidence, each invalid scope/provenance field, exact retention, metadata boundaries, timestamp retention, distinct scopes/evidence in equality, coexistence of conflicting claims, private construction, no boolean conversion and no ordering. Record executed counts and prerequisites in `docs/evidence/009.md`.

## Security Impact

Caller-supplied metadata is untrusted. A structurally valid claim does not prove its assertion, grant authority, establish host identity or satisfy production admission. Existing authority types and runtime threat assumptions remain unchanged. UNKNOWN, UNSUPPORTED and FAILED must never become positive evidence through defaults or aggregation.

## Rollback

Revert this module and its tests/documentation. There is no persisted format, runtime grant, service, credential or external effect to undo. Keep issue #9 open until its PR is reviewed and merged.

## Outcome

Implementation and fresh review are complete at the metadata/API boundary. Counts, prerequisites and limitations are recorded in `docs/evidence/009.md`. Open a PR from this branch and stop for user review; issue #9 and NEXT remain on #9 until merge. No runtime or evidence authenticity claim follows from these checks.
