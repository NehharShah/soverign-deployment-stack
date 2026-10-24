# Enterprise integrations

Design targets only; none is implemented at bootstrap. P0 is integration priority, not a claim that every component is needed for issue 008. Every named product/provider is optional to core semantics; a deployment requiring its particular provider treats failure as a prerequisite failure. V0 enforces no vendor dependency.

For every adapter ask: **Does this increase workload authority?** Compare actual operations/resources/constraints and data channels to the independently approved ceiling. TCP reachability to Stripe is not equivalent to `stripe.payment_intent.create`. Reject unsupported production constraints and report weaker enforcement explicitly; do not hide it behind a provider name.

| Priority | Integration | Trust assumptions | Authority impact | Failure behavior | Standard | TCB expansion when enabled | Owning issue |
|---|---|---|---|---|---|---|---|
| P0 | OCI registries | Digest integrity, TLS, verification roots and safe extraction | Only artifact bytes; no runtime grant | Fail required pull/verification, no mutable-tag fallback | OCI Image/Distribution/referrers | registry client/verifier/extractor | 050,054 |
| P0 | GitHub Actions / generic CI | Builder and approval identities separated; runner untrusted for runtime policy | Artifact candidate only; CI cannot self-approve production | Failed evidence/approval stops deployment | OCI, OIDC, SLSA/in-toto | build and admission verifiers | 067 |
| P0 | Vault | Host role/lease/account mapping independently approved | Temporary broker authority; no guest token | Deny on missing/expired credential; specify renewal | Vault APIs, DB roles | Vault/provider and connector | 029 |
| P0 | SPIFFE / SPIRE | Host/node attestors and explicit trust-domain bundle roots | Identity only; policy still required | Deny wrong/stale identity/bundle | SPIFFE ID, X.509/JWT SVID, federation | attestors/SPIRE and identity mapper | 064 |
| P0 | OpenTelemetry | Fixed collector destination, ACL and redaction configuration | Telemetry is a bounded data-disclosure channel | Bound buffers; define audit-admission behavior; never direct-network fallback | OTLP | exporter and security audit sink | 065 |
| P0 | Terraform | Human/operator permissions and independent policy approver | No grant from Terraform state or plan alone | Reject unapproved drift/change | canonical API + Terraform provider protocol | provider/API client; never guest | 066 |
| P1 | Tailscale | Host daemon and configured Grants/ACL; tailnet admin trust | Gateway route only; never guest membership | Deny route loss; no public fallback | WireGuard transport + provider API | optional daemon/control service | 068 |
| P1 | Kubernetes Operator | Namespace identity/RBAC, reconciler and node checks | Proposes state; cannot approve wider ceiling | Reject bad CRD/status/epoch and remain unready | CRD/controller conventions | operator control-plane component | 072 |
| P1 | AWS IAM federation | Approved issuer/audience/subject/role/session limits | Temporary host role for exact connector | No metadata/long-lived-key fallback | OIDC, STS, SigV4 | federation provider/IAM policy | 071 |
| P1 | AWS Secrets Manager | Exact account/region/secret reference and host IAM mapping | Credential retrieval does not expand guest operations | Deny missing version/authorization | AWS API/IAM/SigV4 | provider and upstream store | 028,071 |
| P1 | OIDC / Okta / Entra | Issuer keys, audience, nonce, roles and approval separation | Human operations; approval distinct from scheduling | Deny bad issuer/session/replay | OIDC/OAuth2 | IdP and login verifier | 070 |
| P1 | Sigstore | Approved signer/issuer/subject, trust root and offline policy | Artifact provenance only | Reject missing/bad required signature | cosign, transparency bundles | verifier/trust roots | 052 |
| P2 | GCP Workload Identity / Secret Manager | Approved federation pool/subject/service account and resource mapping | Temporary host-side service identity | Deny exchange/secret access failure | OIDC/federation, provider APIs | GCP identity/secret provider | 063 follow-up after 071 |
| P2 | Azure federation / managed identity / Key Vault | Approved tenant/issuer/audience/role and vault mapping | Host connector scope only | Deny token/secret failure; no broad metadata fallback | OIDC/federation, provider APIs | Azure identity/secret provider | 063 follow-up after 071 |
| P2 | WireGuard / native VPC | Host routing/key/peer admin and endpoint ACL | Reachability limited to gateway, still semantic policy | No widened CIDR or fallback route | WireGuard or cloud networking | routing provider + host networking | 069 |
| P2 | Pulumi | Same canonical API and approval boundary as Terraform | No extra authority from programming language/provider | Reject unapproved drift | provider API | optional external IaC component | 066 follow-up |
| P2 | Grafana / Datadog / Splunk / Elastic / New Relic | OTLP collector/exporter credentials stay outside guest | Telemetry only with explicit sink data classification | Bound drop/backpressure; audit policy explicit | OTLP; collector adapters | optional collector/exporter | 065 follow-up |
| P3 | CRI / RuntimeClass | Kubernetes runtime integration and host admission | Must preserve same ceiling and identity binding | Unsupported isolation/admission fails | CRI, RuntimeClass | additional runtime adapter | R05 |
| P3 | Confidential computing / attestation | Named verifier, trust root, freshness and measured TCB | Different host-trust claim; no automatic app safety | Reject stale/incomplete evidence | TDX / SEV-SNP evidence; provider-specific verification | hardware/firmware/verifier/key release | H03 |

## Deployment modes and boundaries

- **Hosted control plane:** optional proposer/scheduler. Independent node acceptance roots, budgets and approved semantic configuration constrain authority; controller availability remains trusted for service continuity.
- **BYOC:** execution and credentials stay in customer nodes. Prefer node-initiated management; no default public SSH/API. Optional Tailscale assists host management/private ingress. Customer VPC/IAM and node administrators remain TCB.
- **Fully self-hosted:** customer supplies node/control API, OCI registry, identity, secret store and OTLP sink; test with Sovereign-operated domains unavailable. Air-gapped mode requires explicit import, root rotation, expiry and update procedures, not a TLS/signature bypass.

The public deployment API uses runtime/connectivity/identity/secrets/ingress/artifacts/policy/observability/attestation/control-transport boundaries. Vendor role ARNs, tailnet identifiers and Vault mounts live only under provider configuration. No generic Rust traits until concrete implementations justify them (063 depends on 068/069/064/065).

Argo CD and Flux may reconcile Kubernetes CRDs; Helm packages the operator; GitLab/Buildkite/generic shell CI use the same artifact/approval API. RuntimeClass/CRI is research after Operator adoption. Headscale compatibility with required Tailscale features must be measured, not assumed. Replaceability is demonstrated by 069/075, not merely an interface name.

Each future provider records semantic configuration digest, credential/account mapping, effective upstream privileges, optional dependencies, failure behavior and conformance-test evidence. Separately trusted admins changing upstream roles must invalidate stale authority evidence; unchanged policy text is insufficient. No provider can silently reset deployment-grant quotas by creating new instances.
