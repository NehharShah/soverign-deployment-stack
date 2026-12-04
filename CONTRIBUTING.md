# Contributing

Thanks for looking at Sovereign. This is a security-focused research
repository, so contribution rules are stricter than a typical Rust
project. Read ARCHITECTURE.md, THREAT_MODEL.md and
SECURITY_INVARIANTS.md before proposing a change: most design constraints
come from those documents and are not re-litigated per pull request.

## How changes land

- Open or claim a GitHub issue first, and scope the change to it. One
  issue per implementation context; one change set per pull request.
- Work on a branch created from the current `origin/main`. Squash-merge is
  the merge mode; the PR must carry behavior evidence, including the
  negative cases, not only the happy path.
- Never push directly to `main`. Implementation commits land via review.

## Before editing

- Inspect the affected code, tests, invariants and ADRs. Check upstream
  documentation for any external API rather than guessing at it.
- For security-sensitive changes, define the expected behavior first and
  create a failing test fixture where practical. Observe the failure,
  implement until it passes, then run the bypass attempts: positive,
  negative and adversarial cases, then the relevant full suites.
- The repository's verification discipline: a missing tool, a skipped
  test, a mocked transport, or an unavailable KVM device is never a
  successful containment test. Real containment claims need real failure
  evidence (an actually attempted connection, actually examined secret
  visibility, an actually attempted write), recorded in docs/evidence/.

## Code standards

- Prefer Rust and existing standards over speculative abstractions, and
  reuse a mature external tool rather than reimplementing it in the
  trusted core.
- `#![forbid(unsafe_code)]` is the default everywhere. Any unsafe
  exception needs a narrowly scoped ADR, invariant analysis, appropriate
  verification (fuzz, Miri or Kani as applicable) and fresh review.
- Keep parsing separate from semantics; reject unknown schema and policy
  features (no silent broadening); fail closed on any authorization or
  evidence error; never relabel an unsupported constraint as enforced.
- Rust formatting and Clippy (warnings denied) are enforced by `just
  check`. Run `cargo fmt` before committing.

## Security review bar

Every significant PR answers in review: with arbitrary guest code
execution, can this change forge identity, obtain secrets, widen network
reach, confuse a broker, escape by redirect, inflate adapter authority,
let a proposal broaden accepted policy, fail open across a restart,
persist where it should not, or affect another workload? Findings are
classified CRITICAL/HIGH/MEDIUM/LOW; CRITICAL and HIGH findings block
merge until fixed or explicitly accepted as out-of-scope risk by the
maintainers. For high-risk changes, review is repeated from a fresh
context before merge, and a self-review does not substitute for it.

## Commands

`./scripts/setup.sh` installs the pinned toolchain and helpers.
`just check` runs formatting, Clippy, workspace tests, doctests and
documentation builds. `just deps` runs cargo-deny and cargo-audit. On
Linux x86_64, `just setup-ci` then `just lint-repository` run the
workflow, shell, Markdown and configuration linters (Python 3.11+).
`just package` builds and smoke-tests the Linux development artifact.
The KVM suites, attack suites, and formal/research harnesses have their
own prerequisites and are documented in
[docs/verification.md](docs/verification.md); KVM fixtures need a
disposable Linux x86_64 host with `/dev/kvm` and are never run against a
production machine.

## Documentation and evidence

Update affected documents and ADRs when behavior changes. Accepted ADR
decisions are not quietly rewritten; supersede with a new ADR instead.
Tests and evidence must record runtime and tool versions, fixture
digests, test counts, and skipped or unexecuted results. Avoid secret
payloads and terminal escape sequences in logs and fixtures. An explicit
evidence status (ENFORCED, OBSERVED, DECLARED, DEGRADED, UNKNOWN,
UNSUPPORTED, FAILED) attaches to every security-facing claim; passing
unit tests do not upgrade a claim's status by themselves.

## Submission and licensing

Contributions are accepted under Apache-2.0, matching LICENSE. No CLA is
required. Use focused commits and a PR that links the active issue, the
relevant invariants, the acceptance evidence, negative cases, and
remaining limitations. A green CI run does not imply production
readiness, package publication, or a release; publication steps are
explicit maintainer actions with their own gates
([docs/release-gates.md](docs/release-gates.md)).
