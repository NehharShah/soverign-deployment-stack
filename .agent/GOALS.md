# Current project outcome

Develop a provider-independent authority/evidence contract for ordinary apps in hostile guests by composing existing isolation, identity, policy, broker, artifact and telemetry systems. The 2026-10-24 landscape verdict is MODIFY. Credible composition is the baseline; no runtime/platform novelty is assumed.

V0 candidate: Firecracker + immutable Linux + no general NIC + vsock + trusted host mediation. The full guest is hostile. Allowed application operations and data disclosure through allowed channels remain possible. No dependency on Sovereign SaaS, Tailscale, a cloud, Kubernetes or a new secrets/identity/package ecosystem.

Release gates are real local RCE containment, useful allowed/denied operations, honest authority reports, OCI/SPIFFE/OTLP/Terraform, optional Tailscale, self-hosting, Kubernetes adoption, automated attacks and documented limitations. Bootstrap does not meet these gates. Reevaluate the landscape kill criteria before expanding scope.
