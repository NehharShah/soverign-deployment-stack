# Breach Atlas runtime adapter (M1 Gate 1 lanes L1/L2) plan

## Purpose

Issue #208 (labelled risk:high): no historical CVE application runs
inside the guest today. Build the narrowest reusable runtime-adapter
lane so ONE genuine historical vulnerable application (pilot P1:
php-cgi 5.4.1) can be imported, booted, probed and torn down
deterministically. Depends on #206 (merged) and #207 (merged).
INV-004, INV-007 (build plane grants no runtime authority), INV-008,
INV-014.

## Context

The guest is an exact-closed-inventory ext4 image (no shared libraries,
no dynamic loader — `require_static_x86_64_elf` demands no PT_INTERP /
PT_DYNAMIC). The existing `with_app()` imports one pinned STATIC PHP
8.3.32 CLI with structural ELF checks and digest pins
(`crates/guest-image/src/recipe.rs`, `scripts/kvm/prepare_rce.py`,
`tests/kvm/artifacts.json`). The KVM execution vehicle is the
hosted-runner dispatch path; PR CI skips KVM legs. macOS/local runs
record the named missing prerequisite and never a skip.

## Decisions

- **Build, not download (X-BUILD is the named failure path):** no
  prebuilt php-cgi 5.4.1 CGI-SAPI artifact is expected to exist
  obtainable with a verifiable provenance chain; a 2012-era
  dynamically-linked distro binary is structurally inadmissible to
  this guest anyway. The probe therefore BUILDS it: pin the upstream
  SOURCE tarball (php-5.4.1 from museum.php.net) by sha256, compile
  statically against musl (`musl-gcc` via `musl-tools` on the Linux
  runner) with CGI SAPI and almost everything else disabled, and
  record binary + any auxiliary digests in the artifacts pin pattern.
- **Two-phase pin protocol:** phase A (probe) runs the build on the
  hosted runner and reports digests — the FIRST dispatch is an honest
  experiment, not evidence of a pin; phase B commits the recorded
  digests into the pin file, after which every later build fails
  closed against them. A rebuild that is not byte-identical to the
  pin is a named failure, never a silent re-pin.
- **Recipe extension stays host-testable:** per-scenario closed
  inventory import with ldd-digest validation (the #12 pattern), the
  exact reuse of `require_static_x86_64_elf` structural checks, and
  scenario-scoped state cleaning on teardown, all testable on any OS
  without hardware.
- **Reuse the controller patterns:** launch/stop/replacement via the
  `tests/kvm/issue_010.py`/`issue_017.py` controller lineage;
  clean-start proof reuses the harness residual-detection discipline.

## Implementation Plan

1. ExecPlan (this file). Failing-first negative tests where host-side.
2. `scripts/kvm/probe_php_cgi.py` — pinned-source download, musl
   static CGI build, structural ELF validation, digest report;
   `X-BUILD` named failure output, never a skip.
3. `crates/guest-image` recipe extension + unit tests (inventory
   validation, injected-extra-file rejection, mutable-tag rejection).
4. `scripts/kvm/prepare_php_cgi.py` + `tests/kvm/issue_208.py` (KVM
   suite): deterministic launch/stop/clean-start on hardware.
5. CI: wire the probe + suite into the dispatch-only path in
   `.github/workflows/ci.yml`; dispatch on the issue branch; iterate
   on real failures; commit phase-B pins; re-dispatch for the final
   candidate SHA.
6. Fresh reviewer (risk:high). Resolve HIGH/CRITICAL pre-merge.
7. PR, squash merge at the verified head SHA; post-merge main CI.

## Verification

- Host-side: `cargo test --locked -p sovereign-guest-image`;
  `cargo test --locked --workspace`; `cargo fmt --check`;
  `cargo clippy ... -D warnings`; `just check`; `just deps`.
- Hardware: `python3 scripts/kvm/probe_php_cgi.py` +
  `sudo env SOVEREIGN_KVM_TEST_HOST=1 python3 tests/kvm/issue_208.py`
  on the hosted-KVM dispatch run; run ID recorded as evidence.
  Local (macOS): the named missing prerequisites, not a skip.

## Security Impact

BUILD PLANE ONLY until invoked by the dispatched test: the adapter
never grants the guest new authority (INV-007); the scenario app is
imported into the closed inventory exactly like the #17 fixture, with
the same digest discipline; the runtime lane exists so Gate 1 (#209)
can execute a real CVE inside the boundary with host-side-only
observation. Recording X-BUILD honestly would shrink the Atlas corpus,
not the invariant set.

## Unknown assumptions / stop conditions

- musl-1.2.5 + modern toolchain compatibility with PHP 5.4.1 is the
  main technical unknown; if it cannot be made to build, the ledger
  records `X-BUILD` for P1 and P1 is replaced per selection-protocol
  rules — that IS a complete issue outcome.
- Stop conditions: if the guest application import would require
  weakening the closed inventory or granting guest network reach
  beyond the declared connector policy, stop and report.

## Rollback

Revert the branch commits; no persistent state, credentials or
authority are touched; the recipe extension features behind new code
paths unused by existing suites (issue_017's php/CLI path unchanged).

## Outcome

Pending.
