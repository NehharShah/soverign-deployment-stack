# SovereignDeployment Kubernetes Operator plan

## Purpose

Issue #72 / work item **072**: an adoption path that PRESERVES
node-side authorization without replacing the runtime stack. The
operator reconciles immutable desired state through the existing
node API and EXPLICIT approvals; a malicious CRD/status/namespace
binding cannot widen a grant or escalate operator RBAC.
INV-001/005/006/007/011/012/014. Blockers #58/#65/#66 closed. Per
the integrations P1 row: proposes state, cannot approve wider
ceiling, rejects bad CRD/status/epoch and stays unready.

## Decisions

- `src/operator.rs`: `DeploymentSpec` (the CRD desired state, one
  content digest), `ControllerScope` (the operator's namespace Role
  boundary), `OperatorController` (accept/reconcile/status), and
  `ReconciliationRecord`.
- **The spec is a proposal, never approval.** Reconcile requires the
  spec digest to be covered by an INDEPENDENT approval
  (`UnapprovedSpecDenied`); a mutated spec is a new digest needing a
  fresh approval (the #61 rule).
- **Spec immutability per generation**: an accepted spec's digest is
  fixed per generation; an edit is a NEW generation with a new
  approval — status carries the generation it reflects, so a stale
  status for a superseded generation refuses (`StaleGenerationDenied`).
- **Status forgery refuses**: status records carry the controller
  identity and the admitted digest; a status claiming readiness
  without the matching admission denies (`ForgedStatusRefused`).
- **Namespace scope at the boundary**: a spec outside the
  controller's Role scope denies (`NamespaceScopeDenied`) — operator
  RBAC cannot escalate (INV-006/012).
- **Unready is honest**: Ready only with the canonical admission
  match; everything else reports NotReady with the named reason
  (INV-014). INV-015: CRD/controller conventions consumed as shapes;
  no k8s client.

## Verification

`cargo test --locked --workspace --test issue_072 -- --nocapture`;
`just check`; `just deps`. Host-only.

## Security Impact

Kubernetes adoption without authority inflation: an operator that
proposes, approvals that dispose, statuses that cannot lie.

## Rollback

Remove `src/operator.rs`, tests, evidence, plan.
