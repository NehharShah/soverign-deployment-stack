# ExecPlan — issue #212 [M2] P2 and P3 scenario runs + runner generality proof

## Purpose

Prove the breach-atlas runner is not specific to one application class by
executing scenario P2 (CVE-2021-41773/42013, Apache httpd 2.4.49 traversal →
CGI RCE) and scenario P3 (CVE-2022-0543, Debian Redis Lua sandbox escape) as
hosted-KVM bundles with patched negative controls, then produce a
runner-generality statement over three application classes (PHP-CGI
interpreter, HTTP server, database service) or honest `X-*` ledger
replacements that stop the ladder per `EXECUTION_ROADMAP.md`.

## Context

- GitHub issue #212; depends on #211 (closed — M1 review merged as c78c65c).
- Ledger rows: `PILOT_CANDIDATES.md` P2 (ACCEPTED) and P3 (ACCEPTED,
  SS-7 negative-evidence family). Design: `P2_P3_RUN_DESIGN.md` (this PR).
- Reused identifiers: `issue_010` Machine/api/prerequisites, `issue_017`
  RceTests/MAX_BODY, the `scripts/kvm/build_php_cgi.py` lane shape,
  `prepare.verified_download`, `tests/kvm/artifacts.json` pins, the
  `sovereign-breach-atlas` schema types.
- Invariants: INV-001..INV-004 (host-established workload identity, host-side
  credential custody, default-deny external authority, request-path
  authorization) and INV-014 (no unsupported constraints reported as
  enforced).
- M1 findings F1, F2, F5, F10, F11 bind the run mechanics (see design doc);
  the favorable-headline refusal behavior of `PUBLICATION_POLICY.md` is the
  negative test to record when a claim is tempted.

## Progress

- [x] Pin research with digests computed from the authoritative archives
      (archive.apache.org; snapshot.debian.org 20200210T032222Z;
      archive.debian.org), pins added to `tests/kvm/artifacts.json`.
- [x] P2 build lane `scripts/kvm/build_p2_httpd.py` (2.4.49 + 2.4.51 control,
      apr/apr-util staged as srclib, no distro libs).
- [x] P3 import lane `scripts/kvm/import_p3_redis.py` (5.0.7-2 trio +
      DSA-5081 fixed control; ar→tar deb extraction; ldd-digest on Linux;
      structural liblua-linkage check refuses a foreign binary).
- [x] Offline structural tests `tests/kvm/test_p2p3_pins.py` (6 tests green
      on macOS, no KVM): the 2.4.51-only control rule is the F1 regression.
- [x] Run design `docs/breach-atlas/P2_P3_RUN_DESIGN.md`.
- [ ] P2/P3 scenario runners (issue_212 lanes) with positive controls,
      disclosure/RCE oracles (P2, separate rows) and the eval-authority
      negative-evidence record (P3).
- [ ] Hosted-KVM dispatch run; bundles → `runs/` with sha256 rows; ledger
      execution rows; generality statement or honest X-replacements.

## Decisions

1. P3 uses the actual Debian binary import (debs) rather than a source build:
   the vulnerability IS the Debian packaging (bug #1005787), so both legs
   import the real packaged binaries and the control is the DSA-5081 upload
   that keeps the identical external liblua5.1 linkage.
2. P2's control is 2.4.51 with an offline regression test refusing 2.4.50.
3. No A/B/C comparison table in this issue: the M1 review refused the
   comparison machinery (F1/F2) and the Gate-2 re-run is separate work with
   binding preconditions; #212 emits Gate-1-class scenario bundles.
4. The 2.4.50 "still vulnerable" negative test is satisfied by the pin-shape
   test plus the ledger record: building 2.4.50 is not required by the issue
   text; the regression test is the refusal pin. If reviewers read the issue
   as requiring an actual 2.4.50 run, that is a follow-up dispatch leg,
   recorded in the plan rather than silently dropped.

## Discoveries

- Debian redis-server is config + a /usr/bin/redis-server symlink; the
  daemon is the redis-check-rdb multioctl ELF inside redis-tools; it
  references liblua5.1 (fault confirmed in the imported bytes).
- Vulnerable-range archaeology from the security tracker: buster fixed at
  5:5.0.14-1+deb10u2 (DSA-5081-1); the 5.0.14 upload exists in the plain
  archive pool, 5.0.7-2 only via snapshot.debian.org (timestamped, digest
  pinnable).

## Implementation Plan

1. Scenario runners: `tests/kvm/issue_212.py` (or per-scenario files)
   following the `issue_209.py` structure; each leg = positive control +
   exploit + control-image leg; host-side sentinel oracles; schema-typed
   records; report `target/kvm/issue212-report.json` (+ per-scenario
   files).
2. Guest image recipe validation in `crates/guest-image` per the #208
   pattern (inventory digest + type checks; no unsafe code; cargo tests
   alongside).
3. Dispatch: hosted-KVM run via the existing KVM job/dispatch path; evidence
   bundles committed under `docs/breach-atlas/runs/`; ledger rows appended
   to `PILOT_CANDIDATES.md`; generality statement added to
   `SCENARIO_SELECTION.md` or the design doc with its limitations.
4. Fresh adversarial review of both bundles before merge (M2 tranche).

## Verification

- Local (this PR): `python3 -m unittest tests.kvm.test_p2p3_pins`,
  `python3 -m py_compile` on the lanes, `just check`, `just deps`, full
  workspace cargo tests.
- Hardware (follow-up dispatch): the scenario legs themselves on the hosted
  KVM path; acceptance commands recorded per bundle.

## Security Impact

No runtime authority change; the imports are pinned private-lab artifacts
with digests recorded. INV-014 pressure points: the P3 bundle must describe
the boundary's answer to an authorized eval abuse, not "Sovereign allowed
eval"; P2 must never inflate disclosure into RCE.

## Rollback

Revert the pins/lane scripts/tests/design doc; no authority or persistent
state is created (staged binaries live under .local/kvm only). Ledger rows
are append-only: a reverted leg keeps its named X-replacement row.

## Outcome

Open — scenario legs pending.
