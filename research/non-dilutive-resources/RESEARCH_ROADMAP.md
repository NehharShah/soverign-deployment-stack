# Research roadmap the resources would unlock

Ordered by (credibility per credit spent). Each entry states its existing
implementation prerequisites so nothing here is invented to justify credits.
The current-state numbers and maintenance points trace to
docs/verification.md and the release-gates table.

## R1. Consolidated KVM round on longer-lived capacity

- Question: do release-gate rows 6-7 (immutable root, persistence) hold in
  one consolidated OBSERVED round, and do the AT-009..AT-011 attack rows
  reproduce across >100 launch cohorts without flake?
- Prereqs: existing suites; scripts/kvm/prepare.py reproducibility.
- Infrastructure: one long-running KVM-capable Linux x86_64 instance or
  repeated CI dispatches.
- Deliverable: consolidated gate table re-run; new evidence doc; optionally
  scheduled soak artifacts.
- Without credits: impossible beyond the 15-minute hosted-runner ceiling
  (already used to good effect post-publication).

## R2. Comparative sandbox-boundary study (E2B et al.)

- Question: how does a commodity agent-sandbox runtime boundary (E2B) compare
  to the Sovereign Firecracker boundary on the documented axes
  (credential blast radius, network egress policy, host identity trust,
  response filtering)?
- Prereqs: the transport/gateway suites; a threat model harness. Method:
  run the E2B sandbox under the same attack fixtures where applicable;
  publish either outcome.
- Deliverable: a comparison doc + report; the honest kind of "independent
  benchmark" E2B's program would also value.
- Without credits: impossible: it needs a paid runtime at usable scale.

## R3. Confidential-computing measurement (H03 follow-through)

- Question: does remote-attestation-verified CVM launch (AMD SEV-SNP /
  TDX) measurably change the trust boundary the gateway operates against,
  and can the explicit-writable-state discipline survive TEE-swizzled boot?
- Prereqs: the H03 record; ext4/guest-image recipe; no confidential claims
  exist today.
- Infrastructure: SEV-SNP/TDX-class compute: AWS Activate credits are the
  only verified-free current path; Denvr/CoreWeave/Crusoe outreach next.
- Deliverable: attested launch evidence; a NOT-APPLICABLE-or-enforced
  status for the confidential-computing claim in the release-gates table.

## R4. Recorded adversarial suite with fixed model versions

- Question: does LLM-guided attack generation against the ingress/parser
  surface find shapes the static fuzz corpus misses, under fully recorded
  conditions (model, version, seed, denials)?
- Prereqs: the connector fuzz + the protocol fuzz; bounded budgets.
- Infrastructure: modest inference credits (the smallest tiers).
- Deliverable: one recorded suite appended to the attack matrix with its
  denials; publishing negative findings is part of the method.

## R5. External audit of the trusted-host gateway

- Question: does an outside review of gateway.cpp-equivalents in
  src/ + crates/transport find evidence-time failures the fresh-review
  rounds could not?
- Prereqs: none; the code is the record.
- Infrastructure: an audit slot (OTF Security Lab-type) or one paid review
  milestone through a grant.
- Deliverable: audit findings recorded in docs/reviews/ with dispositions,
  regardless of outcome.

## R6. Multi-provider provider-replaceability legs (INV-015)

- Question: does the non-provider semantic core stay byte-identical when
  the connectivity and secret providers move across two clouds with the
  SAME approved policy digests?
- Prereqs: the tailscale/vpcroute/native-VPC suites; provider swap bodies.
- Infrastructure: two small cloud accounts with credits? no: even small
  AWS + Civo grants would do; experimentation only.
- Deliverable: evidence that the semantic core is provider-independent in
  fact, not just design.
