# ExecPlan requirements

An ExecPlan is required for a new runtime boundary, security protocol, provider API, identity change, capability semantics or multi-module security-sensitive work. Store an issue-specific plan in `.agent/plans/` when that issue begins; no speculative empty plans.

Use these sections: Purpose; Context; Progress; Decisions; Discoveries; Implementation Plan; Verification; Security Impact; Rollback; Outcome.

Include issue ID, invariant IDs, ADRs, trusted/untrusted inputs, precise positive/negative scenarios, commands and required hardware/services. Record unknown assumptions and stop conditions. Update discoveries as evidence arrives. Rollback must explain authority and persistent-state effects, not merely git revert. Completion requires reproducible acceptance evidence and fresh high/critical-risk review.
