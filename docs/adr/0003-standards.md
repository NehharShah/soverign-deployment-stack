# ADR-0003: Standards and interoperability

Status: accepted direction; integrations unimplemented. Date: 2026-10-24. Issue: 006. Invariants: INV-007, 011–015.

Use OCI Image/Distribution/referrers and BuildKit, SPIFFE/SVID/SPIRE and explicit federation, OIDC, OpenTelemetry/OTLP, SPDX (accept CycloneDX through tooling), Sigstore/cosign, SLSA/in-toto and TUF-informed offline update trust. Terraform is first IaC integration; generic CLI/API remains canonical. Kubernetes begins with an Operator/CRD; CRI/RuntimeClass is later research. Existing GitHub/GitLab/Buildkite/Argo/Flux workflows remain usable.

Prefer Cedar's embedded Rust engine and typed schema; issue 021 must compare OPA with deterministic input, error and analysis tests before shipping the engine. Follow-up evaluation, 2026-11-20: issue #021 ran that executable comparison (shared 15-case corpus, determinism passes, fail-closed mapping, forbidden-IO enforcement) and selected Cedar as the gateway engine, with OPA's integration obligations documented; see ADR-0006 and the scoped record in [docs/evidence/021.md](../evidence/021.md). No new policy language, package format, identity ecosystem or generalized secrets vault. Vault/cloud STS and secret stores are external providers; broker holds credentials. Provider-specific fields stay under provider configuration.

Tailscale, WireGuard, native VPC and no-private-network configurations remain replaceable. Tailnet membership belongs to the host/gateway, not guest. OTLP avoids vendor SDKs in core. Fully self-hosted and air-gapped modes must not require Sovereign SaaS. External Go providers are acceptable; introducing Go into the trusted core merely for ecosystem convenience is rejected.
