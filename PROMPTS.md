# Execution workflows

## Bootstrap

Read the founding brief's scope, inspect repository/host/access, research collisions and choose GO/MODIFY/STOP. STOP means research only. Otherwise document security/ADRs, create minimal health workspace and a dependency-checked issue backlog. Validate, obtain fresh high-risk design review, commit, and stop before product implementation.

## Issue worker (fresh context)

Read AGENTS.md → NEXT → active issue → invariants → ADRs → code/tests. Verify open status and all blockers. Fetch main and create a fresh issue branch from the updated origin/main. Search, plan narrowly, create meaningful failing tests, implement only scope, run targeted/negative/full relevant checks, inspect diff, adversarially self-review, update docs/evidence, request fresh review for high/critical risk, push the branch and open a PR against main with a closing issue reference, then STOP for user review. Keep the issue open and NEXT unchanged while review is pending. After user approval, squash-merge; only then update NEXT and begin another issue from a fresh branch based on the new main. If blocked, record the blocker and stop. Never push implementation directly to main.

## Adversarial reviewer (fresh context)

Read issue scope and actual diff independently. Assume arbitrary guest/kernel code execution. Attempt to falsify identity, policy subset, credential non-disclosure, fail-closed behavior, normalization, revocation, persistence and cross-workload claims. Inspect tests for false positives and skipped paths. Classify findings CRITICAL/HIGH/MEDIUM/LOW/INFO with path, counterexample and needed evidence. Do not implement unrelated changes. Distinguish model assumptions from verified runtime behavior.

## Milestone reviewer

Check every issue dependency/status and acceptance artifact. Re-run representative positive/attack scenarios on required hardware, inventory missing/skipped tests and limitations. Confirm enterprise/provider replaceability and source provenance. Do not close with unresolved CRITICAL/HIGH findings absent explicit maintainer acceptance of out-of-scope risk. Reevaluate the research kill gates. Update NEXT based on unblocked priority, then stop.
