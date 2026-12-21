# Single-node deploy: independently approved grants plan

## Purpose

Issue #58 (area: cli, risk: high, phase 4): the deploy flow — a
digest-bound approved configuration is submitted to ONE node; the node
independently revalidates against its own approval records: ceiling,
budget, provider mapping, digest. Unapproved grants, provider-mapping
switches, replica counts over the ceiling, replays and mutable tags
all deny. INV-001/005/006/007/011/012/014. Blockers #57/#48 closed.

## Decisions

- `src/deploy.rs`: a `NodeDeployGate` keyed by its own node id and its
  OWN `GrantRegistry` — the only grants it holds came through the
  approval path; the control plane never writes it. Admissions compose
  `grant::admit_instance` (tuple re-check + ceiling + budget
  reservation) with the deploy-specific gates.
- `DeploySubmission` = the control-plane envelope: grant id, the full
  presented tuple, a replica count, an admission nonce
  (`OperationToken`, validated) and the artifact as `oci::Digest` — a
  mutable tag is structurally inexpressible and surfaces as
  `MutableTagRefused`, never a silent match.
- Named denials: `UnapprovedGrant` (not in the node's approval
  records), `WrongNode` (foreign node presentation), `MutableTagRefused`,
  `DigestMismatch` (configuration digest off the approved tuple),
  `ProviderMappingMismatch` (control-plane provider switch — mapped
  from the tuple re-check), `ReplicaOverCeiling` (requested count over
  the approved ceiling), `ReplicaCeilingExhausted` and
  `BudgetExhausted` (mapped from the registry), `ReplayDenied` (a
  nonce that already committed — the replay set survives renewals),
  `MalformedSubmission`.
- `AdmittedDeploy` carries the submission digest, the grant epoch and
  the charged reservation — an honest record; runtime isolation is
  NOT claimed here (INV-014).
- CLI unchanged: this is the library admission layer the runtime wiring
  consumes.

## Verification

`cargo test --locked --workspace --test issue_058 -- --nocapture`;
`just check`; `just deps`. Host-only.

## Security Impact

The node's accounting and approval floor hold against a malicious
control plane: nothing the plane submits can broaden, swap, replay or
re-budget an approval. ENFORCED at the gate; runtime stays upstream.

## Rollback

Remove `src/deploy.rs`, tests, evidence, plan.
