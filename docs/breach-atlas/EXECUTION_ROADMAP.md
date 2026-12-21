# Breach Atlas — execution roadmap (M0)

Milestone gates and the ordered issue dependency structure. No issue is
complete when its PR merges; completeness = its stated evidence
requirements exist. Hardware gates stay unverified until a real run
evidences them (`AGENTS.md` rule 3, `docs/evidence/083.md` precedent).

## Gates

| Gate | Meaning | Current status |
|---|---|---|
| Gate 1 | ONE genuine historical CVE reproducible end-to-end inside Sovereign on actual Linux/KVM hardware, with host-observed post-compromise effects | **PASSED (2026-12-09)** — P1 CVE-2012-1823: issue_209 all four tests green on the hosted KVM path (run 48254639253, commit 7562e9a): 5.4.1 vulnerable with host-side sentinel write+read-back (`"vulnerable": true, "control": true, "tests": [2, 2]`), byte-identical transaction inert on the 5.4.3 control (5.4.2's first fix leaves the '='-bearing argv path open — CVE-2012-2311, so 5.4.3 is the pinned control). Scope unchanged: private-lab reproduction, no containment or production-admission claim. Re-reviewed in M1 (issue #211) via a second dispatch of the same lane (run 48815166703, commit 966883157f29, bundle under runs/issue209-report.json) — reproduction confirmed again, with control-hardening items recorded in ADVERSARIAL_REVIEW.md M1-F12. The same dispatch's Gate-2 comparison (issue210-report.json) is REFUSED — Gate 2 remains NOT PASSED with binding re-run conditions (M1-F1…F5, F8–F11) |
| Gate 2 | exploit + reference app working in every profile claimed comparable (A, B, C) | NOT PASSED — profile B is DECLARED wiring only (`docs/evidence/083.md`) |
| M2+ gates | 3 → 10 → 25 → 50 → 100 verified scenarios | blocked on Gate 1; never expanded ahead of evidence |

## Ordered issues (created under milestones; dependencies explicit)

1. **[M0] Breach Atlas M0 documentation set** — this PR's content;
   complete when the review findings below are dispositioned and the
   set is on main.
2. **[M0→M1] Evidence/result schema crate** — `crates/breach-atlas`
   outcome/evidence/taxon/ledger types with honest-semantics tests
   (host-verifiable on any OS). Depends on 1.
3. **[M1, Gate 1] General-vulnerable-app runtime adapter (lanes L1/L2)** —
   per-scenario guest recipes with pinned inventory; import pinned
   php-cgi 5.4.1; deterministic lifecycle + clean start. Host-verifiable
   parts: recipe validation, inventory digests. Hardware-verifiable
   part: real demo boot on the GitHub-hosted KVM path via
   workflow_dispatch on a non-PR branch (hardware gate recorded as
   separate unverified item, never skipped — the harness fails with
   named prerequisites on macOS hosts). Depends on 2.
4. **[M1, Gate 1] P1 end-to-end scenario run (Sovereign profile)** —
   exploit executes in the private lab, host observes effect,
   per-scenario bundle emitted. Depends on 3. HARDWARE GATE.
5. **[M1, Gate 2] Profiles A and B for P1 + effect-taxon probes on all
   three profiles** — depends on 4 and on closing the #083
   composition-baseline measurement leg. Acceptance includes a WRITTEN
   profile-B design for P1 (egress scoping, unix-socket/credential
   mediation, artifact digests of the B composition) reviewed before
   the Gate-2 comparison runs — review finding: underestimating B is
   the likeliest quiet unfairness. FULLY HARDWARE-GATED.
6. **[M1] M1 evidence bundle + independent adversarial review of the
   measured result** — depends on 5.
7. **[M2] P2/P3 scenario runs + runner generality proof** — depends on 6.
8. **[M3+] methodology/selection-bias audit, then the M4 batch
   execution machinery, then the M5 public read-only site** — gated;
   created only when 7's evidence exists.

## Hardware and external dependencies (explicit, never silently skipped)

- `/dev/kvm` + disposable hosted runner session: via the existing
  `workflow_dispatch` KVM path; PR CI intentionally skips hardware legs
  (`.agent/NEXT.md` standing condition).
- Pinned third-party artifacts (php-cgi 5.4.1, httpd 2.4.49 sources,
  Debian redis 5.0.7 binaries) must enter pin files with digests in the
  `tests/kvm/artifacts.json` pattern; mirrors/network fetches are
  recorded as external dependencies of specific steps.
- Of run acceptance: the CI quota/protocol rule applies — hosted-KVM
  runs are expensive; coordinate dispatch windows with concurrent work
  (see `.agent/NEXT.md`, issue #192 closing round).

## Stopping and failure rules (from AGENTS.md rule 5 and the mandate)

Stop the ladder whenever: a needed capability turns out weaker than
recorded, an unproven necessary assumption surfaces, required hardware
is unavailable, or a finding would weaken an invariant. Record the
blocker; do not improvise downgrades. A Sovereign bypass discovered at
any gate is a finding — recorded, reviewed, and reported, not smoothed.
