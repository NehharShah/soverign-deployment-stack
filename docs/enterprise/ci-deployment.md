# Generic CI and GitHub Actions deployment workflow

Design target for work item **067** (per `docs/enterprise/integrations.md`
P0 "GitHub Actions / generic CI" row). Existing CI produces and deploys
approved artifacts WITHOUT granting production privileges to untrusted
builds. Status: DESIGN DOCUMENT; the reference workflow file
(`github-actions-deploy.reference.yml`) is the reviewed template, and
this text is the contract any CI implementation must satisfy.

## The pipeline: build → sign → SBOM → validate → approve → deploy

1. **Build (untrusted code may run).** PR-checkout code exercises the
   build. The build identity gets `contents:read` (+ its registry
   push scope in the reference workflow) and NOTHING else: no
   deployment secrets, no policy tokens, no approval surface. INV-007:
   the build plane grants no runtime authority.
2. **Sign (keyless, identity-only, PUSH-ONLY).** cosign signs the
   immutable digest with the build's OIDC identity — granted ONLY on
   the push path: a fork pull_request build never mints the
   repository's OIDC identity (the standard PR footgun), and the #52
   verifier MUST pin the signer identity to the full workflow ref
   ("...@refs/heads/main") so PR-minted signatures cannot verify
   regardless. Signing PROVES the build happened; it is never an
   approval (the #52 verifier enforces signer identity; the signature
   alone authorizes nothing).
3. **SBOM (scanner-emitted).** The SBOM binds to the exact digest
   (#51 semantics: only scanner-emitted packages, never a
   complete-inventory claim).
4. **Validate (the verifier gates 050–054).** Digest ingestion, SBOM
   association, provenance (SLSA), cosign verification and the
   artifact-to-instance binding — all against the immutable digest.
   Any missing evidence is a denial; absence is never a pass.
5. **Approve (the INDEPENDENT act).** The human/enterprise approver
   records the approval for the change's content digest (#61/#066
   shape) OUTSIDE the CI build context. The build identity has no
   path to self-approval: no workflow token, action, or event can
   mint an approval record. THE ENVIRONMENT GATE IS TRANSPORT
   AUTHORIZATION ONLY (the platform's required-reviewers gate
   authorizes a RUN, not a digest): the workflow validates the
   #61/#066 approval receipt against the artifact digest BEFORE any
   canonical-API call — a deploy of a digest without a matching
   receipt fails that step.
6. **Deploy (digest-only, environment-gated).** The deploy consumes
   the immutable digest through the canonical deployment API
   (#58 admission and #66 Terraform semantics). Mutable tags are
   structurally refused downstream. The deploy job is the ONLY job
   with the deployment credential, and it runs only under the
   required-reviewers environment.

## Untrusted-PR boundaries (the rules every CI implementation keeps)

- `pull_request` events run build/sign/sbom/validate ONLY. No
  deployment secret exists in that context, and no output of the PR
  job can start a deploy.
- `pull_request_target` combined with a gated live checkout is
  BANNED in this reference: it lets untrusted code reach the base
  branch's secrets.
- The environment gate ("production" with required reviewers) is the
  independent approval's enforcement point; the build job's token
  cannot reach or start it.
- Digest-only propagation: outputs carry the sha256 digest, never
  tags or "latest" references.

## Least-privilege token scopes (per job, never top-level)

| Job | Scopes | Rationale |
|---|---|---|
| verify (PR + main) | contents:read, id-token:write, packages:write | checkout, keyless signing, registry push only |
| approve-and-deploy (main) | contents:read | the deployment credential is the environment secret, not a token scope |

## Generic shell pipeline

The same contract with no GitHub: a shell pipeline runs the same six
stages; the approval stage is an operator-run command against the
canonical API (the #61 ledger/#066 provider), and the deploy stage
runs only after the operator records the approval-digest receipt.
The reference implementation lives at
`docs/enterprise/github-actions-deploy.reference.yml`.

## Trust classification (INV-014)

- The PIPELINE CONTRACT is the deliverable: DECLARED as design.
- Sign/SBOM/validate tool operation: ENFORCED by the repo's verifier
  modules when run (050-054).
- The independent approval: ENFORCED outside CI (the approver's own
  surfaces); CI holds no approval path.
- INV-007 (build plane grants no runtime authority): DECLARED as this
  pipeline's architecture — the build job's scopes and the digest-only
  deploy are the mechanism.
- Live environment behavior: UNKNOWN until a consumer adopts the
  reference (this repository's CI never reads this file).
- UNSUPPORTED: CI self-approval, CI-held deployment secrets in PR
  contexts, mutable-tag deploys, build-plane runtime authority.
- INV-015: GitHub Actions is the REFERENCE platform; the shell
  pipeline is the generic twin, and no provider is required by core
  semantics.
