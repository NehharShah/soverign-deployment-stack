# Agent instructions

Sovereign explores explicit external authority for workloads whose entire guest may be compromised. Read THREAT_MODEL.md and SECURITY_INVARIANTS.md; cite invariant IDs and relevant ADRs for changes. The research verdict is MODIFY: compose existing tools before replacing them.

1. Read `.agent/NEXT.md`, the active issue, relevant ADRs/invariants, code and tests. [GitHub Issues](https://github.com/NehharShah/soverign-deployment-stack/issues) is the sole backlog. Do not store ticket bodies, status registries or issue-publication scripts in this repository.
2. Work on exactly one open, unblocked issue in a fresh context. Verify blockers and architecture still hold. Fetch main and create a fresh issue branch from the updated origin/main; never reuse an earlier issue branch. Search before editing. Use `.agent/PLANS.md` for sensitive work.
3. Run `just check` and `just deps`; targeted commands and attack cases come from the issue. A missing test, no-test run, unavailable KVM or mock is not security evidence. Never weaken checks to obtain green results.
4. Default Rust crates to `#![forbid(unsafe_code)]`. New unsafe code needs an isolated boundary, documented invariants and fresh review. Prefer standards and existing implementations.
5. Stop on invariant weakening, changed core ADR, unproven necessary assumption, unavailable required hardware or broader authority. Document the blocker; do not improvise a downgrade.
6. Update docs and issue evidence, inspect the diff, perform adversarial self-review; high/critical risk requires a fresh reviewer context. Do not close milestones with unresolved HIGH/CRITICAL findings.
7. Push the issue branch and open a PR targeting main, with a closing reference to the issue. Leave the issue open and NEXT on that issue while the user reviews. Do not push directly to main, merge, or start another issue before user review and approval. After approval, squash-merge the PR; only then close the issue/update NEXT and start the next issue in a fresh context and a fresh branch from the new main. If blocked, document the blocker and stop.

Use the existing isolated checkout; do not create a worktree unless explicitly requested. Do not expose secrets in code, fixtures, logs or issue bodies. Exploit fixtures target locally controlled services only. Runtime claims must distinguish DECLARED, UNKNOWN, DEGRADED and tested evidence.
