# SovereignDeployment operator Helm packaging plan

## Purpose

Issue #73 / work item **073**: repeatable installation and upgrades
WITHOUT broad RBAC or unsafe deployment defaults. Render/install/
upgrade/uninstall a least-privilege package in a controlled cluster;
no default cluster-admin, no host-secret mounts, no public management
listener, no unsigned mutable image. INV-014/015 (plus 005/006 by
composition). Blocker #72 closed.

## Decisions

- `docs/enterprise/helm/sovereign-operator/`: Chart.yaml (v2) +
  values.yaml + templates/ — the Deployment (digest-pinned immutable
  image, hard securityContext, no hostPath, no privilege escalation),
  RBAC (a namespaced Role + RoleBinding; cluster-admin is
  structurally refused — `rbac.clusterWide` exists only as an
  explicitly-documented escape hatch that renders a namespaced Role
  with extended rules, NEVER a ClusterRoleBinding to cluster-admin),
  and a ClusterIP-only Service (no public management listener).
- The chart mirrors the #72 controller's actual surface: the Role
  rules cover exactly the SovereignDeployment CR verbs the reconciler
  needs; the values' namespace is the #72 ControllerScope.
- `tests/issue_073.rs`: static structural pins over the chart files
  (no cluster-admin/ClusterRoleBinding-to-cluster-admin, no hostPath,
  the securityContext fields, digest-pinned image, ClusterIP only,
  Role-not-ClusterRole defaults, digest-approval gate retained in the
  env wiring).
- No Helm binary needed (structural pins; INV-014 corridor: render
  behavior UNKNOWN until a consumer runs Helm).

## Verification

`cargo test --locked --workspace --test issue_073 -- --nocapture`;
`just check`; `just deps`. Host-only.

## Rollback

Remove the chart, tests, evidence, plan.
