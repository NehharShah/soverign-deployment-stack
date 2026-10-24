# Fresh-context bootstrap review

Date: 2026-10-24. Scope: research verdict, trust model, architecture, ADRs and subsequent DAG/008 handoff. A separate reviewer context inspected these files and selected sandbox-runtime upstream documents. This is document-level adversarial review, not runtime testing or exhaustive upstream verification.

| Finding | Severity | Resolution | Evidence / future check |
|---|---|---|---|
| R1: replica/restart amplification | HIGH | Approved deployment-grant scope, persistent aggregate counters, replica ceilings, one-node binding, no budget reset on replacement | ARCHITECTURE grant-accounting section; issues 024/048/058/084; AT-009 |
| R2: policy digest omits semantic inputs | HIGH | Approval binds entity/schema/compiler, adapter, provider/account/credential/identity mappings and freshness; separately administered mappings are explicit TCB | ADR-0004; issues 024/058/084; AT-008 |
| R3: inherited comparison cells overstate evidence | MEDIUM | VM credentials/identity made deployment-dependent; Lambda unsupported cells UNKNOWN; Workers unsupported component/OCI assumptions removed | landscape matrix; no provider superiority claim |
| R4: ambiguous downgrade approval | MEDIUM | Requested declaration distinguished from independently accepted ceiling; downgrade cannot waive UNKNOWN containment or required invariant | ARCHITECTURE and ADR-0004 |
| R5: publisher overwrites concurrent human edits from stale snapshot | MEDIUM | Create-only publication; existing remote issues/labels/milestones never patched; local lock and serialized cross-host runs documented | Historical publication helper and preservation regression test, removed after migration to GitHub Issues |
| Missing completion evidence while work in progress | MEDIUM | Final evidence recorded after checks; validator requires file | docs/bootstrap-evidence.md |
| 024 versus 048 accounting scope | LOW | 024 must provide accounting sufficient for its own acceptance; 048 expands concurrency/revocation | [logical 024](https://github.com/NehharShah/soverign-deployment-stack/issues/24) |
| EnforcementStrength could imply assurance ladder | LOW | Scoped semantic descriptor; orthogonal states remain separate | [#8](https://github.com/NehharShah/soverign-deployment-stack/issues/8) |

Reviewer recheck reported **no residual HIGH/CRITICAL finding in the revised bootstrap security design** and confirmed the acyclic 93-issue graph with 008 uniquely unblocked. Final reviewer recheck confirmed the matrix corrections, completion evidence and R5 create-only publisher correction. Research remains source-limited. The reviewer reproduced the publisher stale-read overwrite with a fake API; the create-only correction removes existing-issue writes. Tooling tests are separate evidence; no production security review has been completed.

Residual risks: approved-endpoint reflection, upstream role drift, gateway compromise, allowed-operation abuse, source access gaps, unmeasured compatibility/cost and unavailable KVM. Their requirements and kill gates remain open. Do not treat this review as satisfying release review issue 082.
