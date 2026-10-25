# Contributing

## One issue per implementation context

Read AGENTS.md and `.agent/NEXT.md`. Confirm the issue is open and explicit blockers closed. Fetch main, create a fresh branch from the updated origin/main, plan narrowly and implement only the issue scope. Push that branch and open a PR targeting main with `Closes #<issue>`. Leave the issue open and stop for the user's PR review. After user approval, squash-merge; then close the issue, update NEXT and fetch the new main before creating the next issue branch. Never push implementation directly to main, reuse the previous issue branch or begin another issue before the current PR is merged. Bootstrap is a one-time orchestration exception; it must not continue into runtime implementation. The original bootstrap did not implement issues 008 or 009.

## Search and test first

Inspect code/tests, invariants, ADRs and uncertain upstream APIs before editing. For security-sensitive changes define expected behavior, create a failing fixture where practical, observe the failure, implement, run positive and bypass cases, then relevant regressions. Real network denial requires actual attempted connections; secret absence requires guest-visible inspection; immutable root requires write attempts. Missing commands, skipped tests, mocked transports or absent KVM are not successful containment tests.

## Commands

`./scripts/setup.sh` installs pinned toolchain/helpers. `just check` runs formatting, Clippy, workspace tests, doctests and documentation builds. `just deps` runs cargo-deny and cargo-audit. CI uses the same Cargo commands and dependency script. On Linux x86_64, run `just setup-ci` then `just lint-repository` for workflow, shell, Markdown and configuration checks; Python 3.11 or newer is required. `just package` builds and smoke-tests the Linux development artifact. `just fmt` writes formatting; `just lint`, `just test`, `just test-unit`, `just test-integration` are narrower checks. `just prepare-kvm`, `just test-kvm-harness` and `just test-kvm` prepare and check the Firecracker experiment; the real test requires an isolated KVM host and explicit root opt-in. `just test-security`, `just demo`, and `just benchmark` still exit 2 with the blocking issue. CI triggers, build delivery, test taxonomy and KVM prerequisites are in [docs/verification.md](docs/verification.md).

## Design and security

Prefer Rust and existing standards. Keep parsing separate from semantics. Reject unknown schema/policy features. Default to `#![forbid(unsafe_code)]`; unsafe exceptions require a narrowly scoped ADR, invariants, Miri/Kani/fuzz coverage appropriate to the code and explicit fresh review. Do not add unused traits, empty crates, fake attestation, invented benchmarks or generic network access under a capability label.

Every significant PR must ask: with guest RCE can this forge identity, obtain secrets, widen network, confuse a broker, escape by redirect, inflate adapter authority, let control plane broaden policy, fail open, persist, or affect another workload? Keep CRITICAL/HIGH findings open until fixed or explicitly accepted as out-of-scope by maintainers. Independent review is additional evidence, not certification.

Update affected docs/ADRs and issue verification commands when behavior changes. ADRs record decisions and alternatives; do not silently rewrite accepted guarantees. Normative language has precise scope. Tests and benchmarks must record runtime/tool versions, fixture digests, test counts and skipped/unrun results. Avoid secret payloads and guest-controlled terminal sequences in logs.

## Submission and licensing

Contributions use Apache-2.0, matching LICENSE. No CLA service is required at bootstrap. Use focused commits and a PR linking the active issue, invariants, acceptance evidence, negative cases and limitations. No production deployment, package publication or release follows implicitly from a green bootstrap CI.
