# Generic CI and GitHub Actions deployment workflow plan

## Purpose

Issue #69 / work item **067**: existing CI produces and deploys
approved artifacts WITHOUT granting production privileges to
untrusted builds. Build/sign/SBOM/validate/approve/deploy an
immutable digest with least CI permissions; an untrusted PR or
artifact cannot steal production credentials or approve its own
authority. INV-007/014/015. Blockers #57/#58/#52 closed.

## Decisions

- `docs/enterprise/ci-deployment.md`: the generic pipeline contract —
  six stages (build, sign, SBOM, validate, approve, deploy), each
  with its trust boundary; the BUILD identity can never self-approve
  (the approval is the independent approver's act from #61/066; CI
  holds no approval authority); deployments are digest-only
  (immutable, from 050/054); untrusted-PR boundaries (pull_request
  events get build-only surfaces; pull_request_target with checkout
  is explicitly banned; deploy secrets never exist in PR builds);
  least-privilege token scopes per stage.
- `docs/enterprise/github-actions-deploy.reference.yml`: a REFERENCE
  GitHub Actions workflow (never wired into this repo's live CI):
  three-stage split (verify/approve-gate/deploy), environments with
  required human approval for deploy, explicit least-privilege
  permissions per job, digest passed as an output, no secret echo, no
  credential in PR contexts, cosign keyless signing with the repo's
  identity constraint.
- `tests/issue_067.rs`: static structural pins over the two
  documents — the stage chain exists in order, the approval gate
  separates build from deploy, least-privilege permissions present,
  pull_request_target absent, digest-only deployment, and no
  production credentials in PR-reachable jobs.
- No code change: this is the documented pipeline + verifiable
  reference. INV-007 (build plane grants no runtime authority) is
  the architecture; INV-014: the docs classify what trust is assumed
  where.

## Verification

`cargo test --locked --workspace --test issue_067 -- --nocapture`;
`just check`; `just deps`. Host-only.

## Security Impact

The operator-facing pipeline contract with measurable least-privilege
properties; CI cannot be promoted into an approval path.

## Rollback

Remove the two docs and the test suite.
