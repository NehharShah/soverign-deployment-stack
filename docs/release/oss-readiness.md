# Open-source readiness audit (2026-12-04)

Findings from the pre-release audit against the release criteria. This
document accompanies the first public release, and carries only decisions
that have actually been made on this branch. Release labels, publishing,
and repository visibility remain explicit maintainer actions, not
automation actions, and every one of them is gated behind this document's
open blockers.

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
- Verification: 634 unit and library tests, 552 integration tests, and 68
  API-boundary compile-fail gates, executed green on the audited commit
  (macOS host). KVM suites are declared/on-demand.
- Security posture: `#![forbid(unsafe_code)]` across the workspace,
  least-privilege GitHub Actions permissions (`contents: read`,
  `persist-credentials: false`, SHA-pinned actions), full-history secret
  scan, and no known leak on the branch tip.

## Secret and sensitive-data scan

Full history credential-pattern sweep across the 95-revision history
including AWS key, GitHub PAT, Slack, generic bearer, and private-key
signatures, plus a literal-path `/Users/`, mail address, and hostname
sweep. Result: no real credentials, personal paths, private hostnames, or
private emails in tracked files or committed history. The only pattern
record is `AKIAIOSFODNN7EXAMPLE`, AWS's documented example key used as a
SigV4 spec fixture in tests/issue_071.rs, intended. Fixture IP literals
(10.77.0.0/16, the Tailscale docs control-plane IP) are documentation
values rather than infrastructure, and all tests are host-local. The
private work currently happening on github.com/NehharShah other
repositories, and any personal information in commit authorship (which is
standard and intentionally retained), is out of scope and unmodified here.

No history rewrite was needed.

## Release blockers (maintainer-owned)

1. **Private vulnerability reporting is not enabled on this repository**
   (repo settings, Security => Private vulnerability reporting, or
   `gh api -X POST /repos/.../security-... --input` as the admin). Until
   it is on, SECURITY.md's disclosure path does not exist as written. Do
   not publish, promote, or announce the repository before this flips.
   The same is true, at minimum, for the response ownership commitment
   in SECURITY.md, which needs the maintainer to accept it explicitly.
2. **No CI minutes.** GitHub Actions has been quota-exhausted since
   December 2026, and main-branch and PR runs are refusing to start
   (0-step quota signature). Release verification in CI remains
   DECLARED/UNKNOWN. The maintainer must:
   - re-enable paid action minutes (or allow self-hosted runners) for the
     repo;
   - re-run the KVM limbs on a disposable Linux x86_64 host against the
     release candidate commit, and reclassify the gate table rows;
   - re-execute the release-gates verification table at
     docs/release-gates.md at the release commit.
3. **Unmerged consolidated KVM run.** The end-to-end attacks and
   containment suite have not completed on one consolidated round since
   the latest refactor.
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
