# Open-source readiness audit (2026-12-04)

Findings from the pre-release audit against the release criteria. This
document accompanies the release. The publication itself was an explicit
maintainer decision recorded here: the repository became public and
private vulnerability reporting was enabled on 2026-12-04. The release
label remains the maintainer's call, gated on the open blockers below.

## What is in place

- License: Apache-2.0 committed at LICENSE, with dependency compatibility
  enforced in `just deps` (cargo-deny license checks across product,
  fixture, and research lockfiles).
- Documentation: rewritten README, ARCHITECTURE, THREAT_MODEL,
  SECURITY_INVARIANTS, ADR index, verification taxonomy, release gates,
  attack matrix, docs index at docs/README.md.
- Governance: CONTRIBUTING with the security-oriented PR bar, SECURITY
  with private reporting and scope, Contributor Covenant, GitHub PR
  template, and a review-oriented implementation issue template.
- Verification: 4 unit tests, 552 integration tests in the root evidence
  suites plus 146 crate-suite integration tests, and 68 API-boundary
  compile-fail gates, executed green on the audited commit (macOS host).
  KVM suites are declared/on-demand.
- Security posture: `#![forbid(unsafe_code)]` across the workspace,
  least-privilege GitHub Actions permissions (`contents: read`,
  `persist-credentials: false`, SHA-pinned actions), full-history secret
  scan, and no known leak on the branch tip.

## Secret and sensitive-data scan

Full history credential-pattern sweep across the full commit history
including AWS key, GitHub PAT, Slack, generic bearer, and private-key
signatures, plus a literal-path `/Users/`, mail address, and hostname
sweep. Result: no real credentials, personal paths, private hostnames, or
private emails in tracked files or committed history. The expected scanner
records are AWS's documented example credentials used as specification
fixtures and nothing else: `AKIAIOSFODNN7EXAMPLE` ( SigV4 example access key )
in tests/issue_071.rs, and the matching documented example secret fragments
( `wJalrXUtn...` ) in tests/issue_032.rs, tests/issue_033.rs and
src/awsfed.rs. Secret scanners will flag these as hits; that is the intended
behavior on these intentionally non-secret fixtures. Fixture IP literals
(10.77.0.0/16, and the Tailscale documentation control-plane IP) are
documentation values rather than infrastructure, and all tests are
host-local. Personal information in commit authorship is standard for this
repository and intentionally retained; no other personal data appears in
tracked files or history.

No history rewrite was needed.

## Release blockers (maintainer-owned)

1. **CLEARED 2026-12-04.** The repository was made public and private
   vulnerability reporting was enabled through the repository API
   (verified `{"enabled": true}` on
   `repos/NehharShah/soverign-deployment-stack/private-vulnerability-reporting`).
   SECURITY.md's disclosure path now exists as written. The response
   ownership commitment in SECURITY.md still needs the maintainer's
   explicit acceptance.
2. **CI execution restored by publication; results pending.** The
   repository became public on 2026-12-04, and public repositories
   execute GitHub Actions on hosted standard runners without consuming
   private-repo minutes. A workflow_dispatch run was started on main at
   the publication commit to verify actual execution of every leg,
   including the Firecracker/KVM job. Until that run is recorded green,
   the KVM, policy-comparison, cross-platform, and delivery legs remain
   honestly DECLARED/UNKNOWN in the release gates table.
3. **Consolidated KVM round pending.** The end-to-end attacks and
   containment suite have not completed on one consolidated round since
   the latest refactor. If the post-publication CI run records the KVM
   job green at this commit, this blocker closes with that run as its
   evidence; otherwise it stays open for a hardware round.
4. **Version, release and changelog states are bootstrap artifacts.**
   There is a crate version 0.0.1, a draft release note in
   docs/release/first-public-release-notes.md, and no CHANGELOG.md. The
   first release can legitimately be 0.0.1 or 0.1.0 at the maintainer's
   choice; the draft notes are a starting point, not a release label.

## Non-blocker observations

- The automation scaffolding (AGENTS.md, .agent/, CLAUDE.md) reflects the
  actual maintainer workflow on this project and is kept. It is indexed
  nowhere from the public README; public readers will find the research
  paper trail (docs/), not the automation residue.
- The GitHub repository description and topics are unset. Suggested:
  description "Host-enforced external authority for attacker-controlled
  workloads: a Rust research runtime for capability-gated, default-deny
  egress over Firecracker microVMs" and topics `security`, `sandbox`,
  `firecracker`, `microvm`, `capabilities`,
  `least-privilege`, `zero-trust`, `policy-enforcement`, `rust`,
  `research`.
- The `AKIAIOSFODNN7EXAMPLE` example key and the wordlist-based protocol
  constants are covered by pattern-based secret scanners as hits: a public
  scanner result is expected there and is a documented false positive.

## Post-release follow-ups

- CHANGELOG.md can be generated from the squash history at first tagging.
- The demo (`just demo`) intentionally fails until the PHP demo runner is
  complete; the README documents this rather than pretending otherwise.
- CI-required TLA+ / policy-engine comparison jobs will close once
  minutes are restored; the fallback harnesses already run locally.
