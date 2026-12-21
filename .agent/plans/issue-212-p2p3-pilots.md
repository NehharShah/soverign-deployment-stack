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
- [x] Runtime closure and PCRE1 resumption fixes (2026-12-16): pcre-8.45
      pin + `--with-pcre`; pinned buster glibc/libatomic/hiredis/jemalloc/
      gcc closure; loader-prefixed daemon-on; imports verify OBTAINED.
- [x] Ladder step 1 verified by hosted dispatch (probe-p2p3-lanes run
      49727272605 on the merged main 80f96e8): FOUR lane outcomes
      OBTAINED — httpd-2.4.49 and httpd-2.4.51 built from pinned PCRE1
      (flipping X-BUILD), and both Debian redis imports with the full
      runtime closure (flipping the P3 reachability blocker). Two
      plumbing defects found and fixed by the probe: the lanes must
      create the .local/kvm staging directory before the first download
      (P2), and the built httpd bytes must be passed to the ELF
      validator (Path is not bytes). Merged as PRs 262-264.
- [x] Hosted-KVM dispatch run; bundles → `runs/` with sha256 rows; ledger
      execution rows; generality statement or honest X-replacements.
      Executed 2026-12-18: CI run 50272884398, all four scenario legs
      true, bundle `runs/issue212-report.json` (sha256 be926163…)
      committed verbatim, ledger rows appended, evidence
      `docs/evidence/212.md`, generality statement in
      `P2_P3_RUN_DESIGN.md`. Ladder record: the executed-leg ratchets
      are PRs #314-#322 (fixture wire-bound condensation; payload CGI
      contract; cgid lane; conf escape; raw-reply stamping; no-CL
      payloads; quoted argv tail — the field-splitting root cause;
      write-leg status honesty; disclosure record honesty).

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

Open — LADDER PAUSED at the hosted-dispatch stage (2026-12-15).

Repair-attempt ledger (CI-repair budget: three; all consumed and then some —
recorded here exactly, not reset by context compaction):

1. dispatch 49475230441 (bab5dbd+): `tarfile.open(fileobj=Path)` bug in the
   freshly written lane — fixed by name-open.
2. dispatch 49476571322 (5959fbd): `--with-apr=<srclib>` rejected because the
   dependency trees must be configured first — restructured to
   pcre2? no: apr-configure → apr-util → httpd chain into the session prefix.
3. dispatches 49477964900 (a53dc5f) + 49479535938 (37ed319): PCRE — wrong
   package twice: httpd 2.4.49 needs PCRE1 (`pcre.h`/`pcre-config`);
   `libpcre2-dev` on the runner provides only `pcre2-config`. Deterministic
   remedy recorded: pin `pcre-8.45` source (last PCRE1 release) or install
   `libpcre3-dev`.
4. dispatches 49481070043 (732043f) / 49483127026 (4993cec) / 49485079567
   (712f287): implemented the ladder-stop semantics (a lane X-BUILD now
   records an honest replacement and P2 legs are NOT_RUN); the runner ran
   only the scenario classes' own tests; P2 legs ate their X-BUILD rows; all
   four P3 tests failed at `enable(instance)` because `daemon-on
   /bin/redis-server` returns status 1 inside the guest — the Debian
   multioctl's loader closure (glibc loader, libc, libcrypt, libpthread) was
   never staged; the import lane only inventories liblua5.1. Deterministic
   remedy recorded: the import lane must produce the full ldd-digest
   inventory of the staged daemon (the php lane's pattern) and the P3 packer
   must stage it.
5. main-branch CI (bab5dbd, run 49475218598) is RED on the same lane code —
   the never-passing P2/P3 steps were therefore stepped back OUT of the KVM
   job (commit 21595b1) to restore the pre-#212 green baseline; the fixture
   machinery, lanes, pins, tests and design doc stay.

Verified facts (no claims beyond them): ~13 of the previous runs show both
redis deb trios importing OBTAINED byte-identically (59cc3067… vulnerable,
7ecb71bf… DSA control); P2's X-BUILD is recorded in PILOT_CANDIDATES.md with
run ids; P3 is X-REACH (unreadable-to-run, not unreadable-to-import).

Resumption path (both named items must reach OBTAINED before the steps
re-enter the KVM job): (a) pcre-8.45 pin + `--with-pcre`; (b) import-lane ldd
closure + packer staging. Then the scenario runner, bundles, fresh review and
the generality statement complete #212.

## 2026-12-16 resumption step 1 (this commit)

Both named resumption items are implemented; the P2 leg still needs the
hosted Linux build to flip X-BUILD → OBTAINED (PCRE1 compiles only there, and
apr 1.7.0 does not build on macOS clang):

(a) P2: `pcre2-10.40` pin REPLACED by `pcre-8.45` (PCRE1 — httpd
    2.4.49/2.4.51 predate PCRE2; the lane passes
    `--with-pcre=$prefix/bin/pcre-config`). Offline regression tests
    `test_p2_dependency_is_pcre1_not_pcre2` +
    `test_p2_lane_passes_pcre_config_not_pcre2_config` pin the F1-shape rule.
(b) P3: the daemons' FULL runtime closure is now pinned, imported and staged:
    buster libc6 2.28-10 (loader ld-2.28.so → staged as
    lib/ld-linux-x86-64.so.2; libc/libm/libpthread/libdl/libcrypt/librt — the
    deb's soname entries are symlinks, the real -2.28.so files are extracted)
    PLUS libatomic1, libhiredis0.14, libjemalloc2, libgcc1, libstdc++6,
    lua-bitop, lua-cjson (redis-tools 5.0.7-2 Depends are the record). Both
    legs import OBTAINED on macOS with a 16-digest closure
    (59cc3067… vulnerable daemon, 7ecb71bf… DSA control — identical to the
    earlier dispatches). The packer stages every closure entry; the runner
    invokes BOTH daemons through the staged loader (`daemon-on
    /lib/ld-linux-x86-64.so.2 /bin/httpd|redis-server …`), the issue-#209
    cgi-on pattern.

Experience notes: the Orca workspace directory
auto-...-20261216T0500 vanished mid-session and then served INCONSISTENT
views of the same paths (edits appearing on Read and reverting on shell
reads); all #212 work moved to the stable worktree at
~/Documents/issue212-work via `git worktree add --force`. Write-vanishing
protocol (verify line counts/md5 after every edit) caught the vanishing AND
a duplicated closure-extraction block that silently discarded the extras.
