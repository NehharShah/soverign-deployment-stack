# Fully self-hosted reference architecture

Work item **075** (per `docs/enterprise/integrations.md` "Fully
self-hosted": customer supplies node/control API, OCI registry,
identity, secret store and OTLP sink; test with Sovereign-operated
domains unavailable).

Status (INV-014): the architecture is DECLARED; the enforcement
points are the modules cross-referenced below (VERIFIED at their own
acceptance level); a live fully-self-hosted deployment is UNKNOWN
until a consumer implements it. CITATION KEY: `#0NN` names the WORK
ITEM (tests/issue_NNN.rs carries the work item in its header);
work-item numbers and issue numbers diverge at work item 063 and
later.

## Component substitutability (no Sovereign SaaS, no vendor lock)

| Component | Self-hosted substitute | Enforcing surface |
|---|---|---|
| Control/deployment API | ANY node runs it; the #058 admission gate and #061 approval ledger are library surfaces | src/deploy.rs, src/lock.rs |
| Artifact registry | The customer's OCI registry; digest-only ingestion, no mutable-tag fallback | src/oci.rs (#050) |
| Artifact verification | cosign/SLSA verifiers against the customer's own trust roots | src/cosign.rs (#052), src/provenance.rs (#053) |
| Identity (operators) | The customer's IdP per #070 (Okta/Entra/generic OIDC) | src/oidc.rs |
| Identity (workloads) | The customer's SPIFFE/SPIRE trust domain per #064 | src/spiffe.rs |
| Secrets | The customer's Vault per #028/#029 | src/vault.rs, src/secrets.rs |
| Telemetry | The customer's OTLP collector per #065 | src/telemetry.rs |
| Connectivity | #068 (Tailscale-class) OR #069 (native-VPC) OR neither — nodes dial out to their own network | src/tailscale.rs, src/vpcroute.rs |
| IaC | The customer's Terraform per #066 (optional; plan-only) | src/terraform.rs |

INV-015: substitutability is demonstrated by the concrete alternatives
(#069 alongside #068; the generic OIDC core under any issuer; the OTLP
shape under any collector), not by interface names.

## Connectivity is OPTIONAL by construction

- No core module requires a connectivity vendor: the #063 seed vocabulary carries no provider name, and both concrete adapters derive from it. A deployment with NO provider routes still admits, launches, and reports (#058/#070 lifecycle) — connectivity is only what the customer's own network already offers.
- Tailscale specifically: UNREQUIRED. Entra/Okta IdPs, S3, Vault, and the OTLP sink all operate without it; the #075 acceptance test pins `mandatory connectivity vendor` absent from core claims.
- The BYOC mode (#074) composes: self-hosted + customer VPC = the fully-customer-owned stack.

## Air-gapped discipline

Run with Sovereign-operated domains unavailable AND without
import/export links: every outside artifact enters through an
EXPLICIT import step with its OWN verification (digest, signature,
SBOM, provenance — the #050/#052/#053 gates run at import time, from
customer-held media), and:

- **Root rotation**: verify roots rotate through an approved,
  digest-bound change; stale roots deny (#052 freshness).
- **Expiry**: exported tokens/credentials expire; expired material
  denies (#070/#071 bounds).
- **Updates**: update bundles are signed by the customer's own
  keyholders (#061 approval), never auto-pulled.

A TLS or signature bypass is NEVER an air-gap mechanism: the same
verifiers run, with customer-held roots.

## Failure recovery

Same as the BYOC table (#074) — every outage fails closed or holds
last-known-good only where the runtime table declares it; no outage
widens authority, and the self-hosted stack adds:

- Sovereign-operated services do not exist in this deployment, so
  their UNAVAILABILITY is the normal state — the acceptance test runs
  with them unavailable by construction.
- No component may grow a mandatory dependency on Sovereign SaaS:
  the INV-015 core claim is pinned by the test suite.

## What never happens (INV-014: UNSUPPORTED)

- A Sovereign-operated service required for ANY core behavior.
- A mandatory connectivity vendor or provider-specific vocabulary in the core.
- An air-gap mechanism that bypasses TLS/signature verification.
- Offline roots or tokens without expiry.
