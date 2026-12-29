# Operator runbook - single-node reference deployment

This is the operator-facing guide for the single-node reference
deployment (work items **290** and **292**): what the CLI gives you today,
where the reference deployment lives, how to verify it, and what each
failure class means. It is deliberately scoped to what is implemented and
evidenced in this repository; anything marked DECLARED is design intent
under the INV-014 vocabulary, never a runtime claim.

Status (INV-014): the CLI surface, the single-node gate and the
lifecycle layer are VERIFIED host-side; a live deployment round is
UNKNOWN until a consumer implements it.

## What the CLI gives you today

The bootstrap CLI implements only `--help`, `--version`, `init <metadata-file>`
and `learn`:

- `sovereign init <metadata-file>` detects supported app metadata and prints
  a reviewable candidate policy document to stdout. It writes NO file, the
  candidate is never a policy, and it carries an empty approved set —
  explicit independent human review is required before anything activates.
- `sovereign learn` prints the OBSERVED candidate report for development
  observations. It claims neither completeness nor permission.
- `sovereign dev` operates the degraded local isolation adapter.
- Runtime, deployment and policy-approval commands are **not
  implemented by design** (see src/main.rs and the README's "What Sovereign
  does not do").

The reference deployment and lifecycle exist as library semantics with
their own acceptance tests (`src/deploy.rs`, `src/lifecycle.rs`,
`src/policy_revision.rs`), not as commands. An operator who needs a live
deployment wires the library surfaces; a live approval/deployment is a
separate, deliberate act that this repository does not fake.

## Deploy - single-node reference (offline limb)

The single-node gate (`NodeDeployGate` in `src/deploy.rs`) composes the
prepare-approve-admit-status-replace-revoke-destroy sequence against the
node's own approval records. Operator sequence:

1. **Prepare** - build the artifact tar layer, ingest it through the OCI
   digest-only path (#050) so the manifest digest becomes the
   digest-pinned artifact identity. Mutable tags refuse at construction.
2. **Approve** - the operator (or an independently trusted party) records
   an approval binding the exact artifact digest, the ceiling and a
   durable budget, and the identity digest. The approval is an
   INSERT-only act keyed to the change digest; it is never a property of
   the build, the scheduler or an IdP role.
3. **Admit** - the node re-checks every tuple at admission (replicas,
   provider mapping, replay, digest). A mismatch refuses loudly; there is
   no silent repair.
4. **Status** - record the instance status; the record's replica count is
   requested, never claimed as isolated runtime reality. Credential
   references never appear in a status row.
5. **Replace** - `NodeDeployGate::replace` carries reservation, budget
   and epoch over unchanged; the old instance is observed and the new one
   is admitted under the same approval.
6. **Revoke** - terminal; stale epochs deny; the grant cannot be
   revived by any path.
7. **Destroy** - `StaleDestroyTarget` refuses a stale destroy; the
   recorded instance must be the exact target.

A failed admission releases its replay-set entries and leaves accounting
unchanged. There is no fallback: if the prepare or admit path refuses, the
state is fail-closed, never a best-effort admitted state.

## Verify

After admission, render the evidence rather than trusting silence:

- The human + JSON authority reports (#39/#40) pin the guest-compromise
  assumption in the header and the maximum authority of the admitted
  tuple. There is deliberately no overall "secure" boolean.
- The verifiable security-evidence plane (#295) produces a closed-field
  envelope with an integrity anchor over all fields and a standalone
  offline verifier (`src/evidence_envelope.rs`). Tampering with any
  field - including the destination - breaks the anchor; the envelope is
  tamper-evidence, never authenticity.
- Retained counters are recorded per refusal class. A denial must carry
  its own named class; an absence must render as absence.

## Operate

The operator's daily questions are answered by the layers:

- **Who may operate?** Operational roles are an explicit finite vocabulary
  (`viewer`/`operator`/`deployer`/`auditor`, #070); no operational role
  carries policy-approval authority - that separation is structural, and
  approval-authority claims deny at map and authentication time.
- **What does the change touch?** Revision previews (`src/policy_revision.rs`)
  expose ordered / unordered / widening counts. A nonzero unordered count
  is never activatable as-is; a nonzero widening count requires a named
  widening review before approval. Rollback is a normal activation of a
  previous epoch, never a reset of budget accounting.
- **Can we roll back safely?** Rollback is a normal activation. Tightening
  never widens; a rollback to looser limits is a widening and must be
  reviewed as one.
- **What happened after a failure?** Every outage fails closed or holds
  last-known-good only where the runtime table declares it; there is no
  outage that widens authority.

## Upgrade and rotate

Upgrades follow the approval path above, not a skip-the-gate path. A
digest-pinned artifact is the only valid artifact: mutable tags refuse at
construction. The trust bundle rotates only through the import ledger -
`rotate` is the only way a generation becomes current (#076), and stale,
unrotated, duplicate and unaudited-bulk refusals each carry their own named
counter.

## What this runbook deliberately does NOT claim

- No `sovereign deploy` / `sovereign approve` / `sovereign revision`
  command exists. This runbook points at library semantics and acceptance
  tests, never at a command.
- No live SPIRE / Vault / OTLP / Terraform / Kubernetes / BYOC round is
  claimed. #291 tranche 3 (Vault) and tranche 4 (SPIRE) are OBSERVED on the
  CI lane; every other integration remains DECLARED or UNKNOWN per the
  honest evidence status in docs/release-gates.md.
- No production-runtime, no KVM, no deployment-live claims: the bootstrap
  implements no runtime isolation and the CLI carries no deployment
  commands by design.
- Gate 2 (superiority over composed baselines) remains NOT PASSED; no
  benchmark superiority is claimed here or anywhere.
