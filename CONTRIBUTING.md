# Contributing

## One issue per implementation context

Read AGENTS.md and `.agent/NEXT.md`. Confirm the issue is open and explicit blockers closed. Plan narrowly, implement only its scope, update evidence and close/block it, then STOP. Bootstrap is a one-time orchestration exception; it must not continue into runtime implementation. Issues 008 and 009 are intentionally not implemented in the bootstrap.

## Search and test first

Inspect code/tests, invariants, ADRs and uncertain upstream APIs before editing. For security-sensitive changes define expected behavior, create a failing fixture where practical, observe the failure, implement, run positive and bypass cases, then relevant regressions. Real network denial requires actual attempted connections; secret absence requires guest-visible inspection; immutable root requires write attempts. Missing commands, skipped tests, mocked transports or absent KVM are not successful containment tests.

## Commands

`./scripts/setup.sh` installs pinned toolchain/helpers. `just check` runs formatting, Clippy, unit and CLI integration tests, and planning validation. `just deps` runs cargo-deny and cargo-audit. CI uses these same script entry points. `just fmt` writes formatting; `just lint`, `just test`, `just test-unit`, `just test-integration` are narrower checks. `just test-kvm`, `just test-security`, `just demo`, and `just benchmark` currently exit 2 with the blocking issue, rather than printing a fake success. Test taxonomy and planned harnesses are in docs/verification.md.

## Design and security

Prefer Rust and existing standards. Keep parsing separate from semantics. Reject unknown schema/policy features. Default to `#![forbid(unsafe_code)]`; unsafe exceptions require a narrowly scoped ADR, invariants, Miri/Kani/fuzz coverage appropriate to the code and explicit fresh review. Do not add unused traits, empty crates, fake attestation, invented benchmarks or generic network access under a capability label.

Every significant PR must ask: with guest RCE can this forge identity, obtain secrets, widen network, confuse a broker, escape by redirect, inflate adapter authority, let control plane broaden policy, fail open, persist, or affect another workload? Keep CRITICAL/HIGH findings open until fixed or explicitly accepted as out-of-scope by maintainers. Independent review is additional evidence, not certification.

Update affected docs/ADRs and issue verification commands when behavior changes. ADRs record decisions and alternatives; do not silently rewrite accepted guarantees. Normative language has precise scope. Tests and benchmarks must record runtime/tool versions, fixture digests, test counts and skipped/unrun results. Avoid secret payloads and guest-controlled terminal sequences in logs.

## Submission and licensing

Contributions use Apache-2.0, matching LICENSE. No CLA service is required at bootstrap. Use focused commits and a PR linking the active issue, invariants, acceptance evidence, negative cases and limitations. No production deployment, package publication or release follows implicitly from a green bootstrap CI.
