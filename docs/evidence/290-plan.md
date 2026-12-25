# ExecPlan - issue 290 (one supported Linux/KVM deployment path)

Status: OPENED (fresh lane; the bootstrap phase of the P0 cluster).

## Goal (from the issue)
Wire the existing deployment/admission, identity, lifecycle, grant and
trusted-gateway primitives into ONE supported Linux/KVM deployment path
for a benign HTTP example: prepare a digest-pinned image, independently
approve an authority ceiling, deploy, obtain status/evidence, replace,
revoke and destroy - with failure-injection denials (out-of-policy,
wrong identity, stale epoch, gateway failure) that never reach the
guest by fallback.

## Existing pieces to compose (no new primitives)
- src/grant.rs (approvals/ceiling/epochs, #260-style replay evidence),
  src/deploy.rs (the admission gate), src/oci.rs (digest-pinned
  ingestion), the trusted gateway (vsock, issue-010..), the Firecracker
  harness (tests/kvm/issue_010..018, 208-213), issue_044/045/047/048
  ledger semantics, the #259 import-check + #258 checks discipline.

## Work items
1. The operator composition module: image-prep -> approval -> deploy ->
   status/replace/revoke/destroy over the existing harness primitives
   (one supported entry point; no hidden defaults).
2. The fixture in tests/kvm (the existing hardware lane).
3. Failure-injection cases x4 (out-of-policy, wrong identity, stale
   epoch, gateway failure) asserting NO direct-network fallback.
4. Status honesty: dev/process mode never equal to KVM isolation
   (INV-014 wording).
5. Evidence: docs/evidence/290.md with the clean-host run + the
   failure-injection record on the exact artifact/policy digests.
6. CI: the lane is a workflow_dispatch-first path (the KVM limb budget)
   with the offline part in the required checks (per #258/#259 discipline).

## Open design decisions for review before implementation
- Entry-point surface: a composed tests/kvm/issue_290.py (the lane
  convention) plus optionally an operator CLI subcommand? (do not
  broaden the public API without a maintainer call).
- The recovery-semantics spec: what restart means for an in-flight
  reservation (renew keeps the ledger - reuse the #260 evidence).
- The immutable backing statement refers to the guest rootfs read-only
  mode + digest pinning (already INV-conformant).
