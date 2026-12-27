# Issue #292 ExecPlan: a runnable customer-owned cloud AND self-hosted reference deployment

Signed-off lane: `issue-292-reference-deployment` from main@1c76d45 (after the #290 deploy lane and the #291 identity limbs).

## Composition inventory (what already exists and is reused)

- The executable single-node deploy lane: `src/deploy.rs` (NodeDeployGate admission,
  DeploySubmission with the #291 identity-config digest, grant budget/epoch), the
  #290 KVM limb (prepare_image -> ingest -> launch -> lifecycle -> teardown) and its
  evidence discipline (docs/evidence/290.md).
- The identity limbs: tranche 1 RS256/JWKS verifier (src/oidc_verify.rs), tranche 2
  identity-config digest binding (GrantError::IdentityDigestMismatch /
  DeployError::IdentityTrustMismatch), tranche 3 the live Vault broker wire path with
  the VaultTransport seam, tranche 4 the SPIFFE mapper.
- IaC/operator sources: `src/terraform.rs` (plan-only per docs), the Helm chart
  `docs/enterprise/helm/sovereign-operator` (#72-75), the docs
  `docs/enterprise/aws-byoc.md` and `docs/enterprise/self-hosted.md` that already
  disclose the integration boundaries.

## The acceptance ladder (each rung records its classification honestly)

1. WORK ITEM A - the reference environment DEFINITION: one reproducible
   composition (customers' own docs: private network, registry, IdP, policy, node
   telemetry) expressed against the EXISTING runtime; the local/self-hosted
   equivalent exercises the same operator semantics on the KVM dispatch lane.
2. WORK ITEM B - offline IaC/manifest tests: plan-shape and template tests that
   never reach a cloud API (deterministic fixtures, digest-pinned artifact
   references verified against the lockfile).
3. WORK ITEM C - the lifecycle leg on the local lane: deploy, in-place update,
   ROLLBACK - asserting at every step that admission stays a customer/operator
   decision (no ambient reach added, unapproved drift blocks, no approval
   authority is created by the integration itself).
4. WORK ITEM D - failure-injection legs: registry, IdP, control path and
   telemetry sink each made unavailable in turn; EVERY one denies/degrades
   WITHOUT authority inflation (named classes; the #291 deny discipline).
5. WORK ITEM E - the self-hosted path evidence: no proprietary control plane, no
   public management listener, no broad cloud IAM, no mandatory networking vendor
   - expressed as runnable local-lane assertions plus the docs mapping.
6. WORK ITEM F - the disclosures: setup cost assumptions (declared, not billed),
   teardown steps, trust boundaries, and a manifest of exactly which live
   integrations were exercised live versus declared. The cloud legs remain
   UNSUPPORTED-by-authorization unless the maintainer separately opts in (the
   issue's own boundary; recorded as such, never collapsed).

## Open design decisions (resolved as work lands)

- D1: does the local equivalent reuse the #290 single-node composition (yes -
  the runtime is the customer-independent core; the "customer-owned cloud"
  piece is the credential/IaC wrapper that STAYS plan-only offline).
- D2: the Helm chart is exercised as template-render offline; no cluster
  reconciliation claim is made without an actual cluster - a local k8s leg
  would need a lane addition and is listed as an outstanding prerequisite
  rather than faked.
- D3: telemetry bounded export is the existing runtime surface; the loss leg
  proves degradation, not authority.

## Work item B progress (this commit): the offline composition limb

- tests/issue_292.rs, four tests over the EXISTING
  src/terraform.rs discipline:
  1. the reference composition deploys (unapproved apply denies
     pre-state), updates (a different change digest that needs its
     OWN approval - the v1 approval grants nothing), and rolls back
     (re-approving the PREVIOUS pinned digest lands on exactly that
     artifact) - no approval authority is ever minted by the
     composition itself;
  2. unapproved drift is NAMED (FAILED-DRIFT, re-comparison proves
     no silent convergence) and still gates new changes;
  3. loss of dependencies (canonical API gone -> FAILED-DRIFT
     without self-healing; teardown authority is separate and an
     approved-but-unrecorded destroy denies);
  4. the self-hosted chart defaults stay pinned (fails-closed zero
     digest, no mutable tags), private (ClusterIP management) and
     least-privilege (namespaced Role, clusterWide false).
- Remaining: the local-lane lifecycle leg (work item C, composing
  the #290 runtime deploy path), the failure-injection legs
  (work item D), the self-hosted path runtime evidence (E) and the
  disclosures (F). The cloud legs remain authorization-only.
