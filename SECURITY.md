# Security policy

Sovereign is pre-alpha research. No version is supported for production
isolation, and the bootstrap CLI does not sandbox applications.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting on this repository (the
"Report a vulnerability" button under the repository Security tab). If the
channel has not been enabled yet, ask the maintainer to enable a private
reporting channel before including exploit details, so the report never
passes through a public surface.

Vulnerability reports go to the project maintainer, who owns triage and
response. There is no monitored security email or paid bounty program. The
maintainer's working commitment is an initial triage response within one
week and a public advisory (or a rationale for no advisory) for confirmed
vulnerabilities once the project makes its first proper release.

## What to include

- The immutable invariant ID(s) from SECURITY_INVARIANTS.md that the report
  bears on, if known.
- The affected commit, configuration and build inputs.
- Prerequisites, including any KVM hardware the reproduction needs.
- Expected versus actual behavior, impact assessment, and a local
  reproduction. All adversarial fixtures must target locally controlled
  destinations. Do not probe third-party systems.
- Any environment assumptions that the claim depended on for testing.

## Scope

In scope: the trusted Rust core under `src/` and `crates/`, the
host gateway and transport, authority and policy semantics, credential
lease and injection boundaries, identity mapping, artifact verification,
and the CI/deployment workflow definitions.

Out of scope: confidentiality or integrity of data inside an already
compromised guest, and attacks that are premised on a host operator or
hypervisor that is already malicious or compromised, which the threat model
excludes by design ([THREAT_MODEL.md](THREAT_MODEL.md)).

Explicitly in scope: any escape or compromise across the guest-to-host
boundary, including the Firecracker/jailer split, the vsock transport, and
the trusted host gateway itself, since that boundary is exactly what the
threat model protects. Abuse that stays inside a workload's approved effect
budgets is a design condition rather than a report; bypassing the budget,
ceiling, or approval controls is in scope.

## Design discussion

Public design questions are welcome as regular issues. Sanitized attack
descriptions (without working exploit paths against real credentials) are
also acceptable in issues. The record of systematic adversarial
experimentation is [docs/security/attack-matrix.md](docs/security/attack-matrix.md).
