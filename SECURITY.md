# Security policy

Sovereign is pre-alpha research. No version is supported for production isolation. The bootstrap CLI does not sandbox applications.

Do not put exploitable vulnerabilities, credentials or customer data in public issues. Use the repository's GitHub “Report a vulnerability” private advisory flow if enabled; availability is not confirmed at bootstrap. If that flow is unavailable, ask the maintainer to enable a private reporting channel without including exploit details. No monitored security email or response SLA has been established; release readiness issue 085 must establish both reporting and response ownership before a release.

Public design questions and sanitized test descriptions are welcome. Scope reports using immutable invariant IDs, affected commit/configuration, prerequisites, expected/actual behavior, impact and a local reproduction. Do not test third-party infrastructure. See THREAT_MODEL.md for residual trust and limitations.
