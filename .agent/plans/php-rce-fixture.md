# Local PHP RCE fixture plan

## Purpose

Implement issue #17 from main `3fd3906` after PR #102 merged and #15/#16 closed. Add a
deliberately vulnerable **local PHP** guest application whose exploitation produces
*genuine command execution inside the Firecracker guest* and records an RCE sentinel,
so that later containment work (#18, #62) tests a real compromise instead of inferring
it from a harmless request. A patched PHP fixture is the negative control. The harness
accepts only the locally controlled fixture; no third-party or arbitrary target.

## Context

Dependency #15 (bounded HTTP ingress to the guest app) is closed; #16 is closed; #17 is
open and unblocked. INV-001 (assume guest compromise), INV-005 (fail closed) and INV-014
(honest status) apply, plus ADR-0001/0002/0004. The V0 data path is
`client → host ingress → per-instance vsock → hostile guest app/bridge`. The guest image
(`crates/guest-image/src/recipe.rs`) is a byte-reproducible BusyBox-only root (busybox +
init + optional guest-bridge) with strict single-file inventory validation. The guest app
today is the Rust echo app in `crates/guest-bridge/src/bin/bridge-fixture/app.rs`, reached
over vsock `APP_PORT` and driven by the issue-015 ingress path and the opcode-7 control
channel. The whole guest is untrusted.

## Progress

Verified PR #102 merged (`3fd3906`), issues #15 and #16 closed, #17 open/unblocked, local
`main == origin/main`, no pre-existing issue-017 branch/plan/test/evidence. Created the
fresh branch `issue-17-php-rce-fixture` from `origin/main`.

This workspace is macOS/arm64 with **no `/dev/kvm`, no firecracker, no dpkg-deb, no
`unshare`, no `x86_64-unknown-linux-musl` target and no php**. The entire KVM/PHP build and
run path is therefore **blocked here**; per the user's direction the implementation and
non-KVM checks are produced now and the real KVM run is deferred to the disposable hosted
Ubuntu x86_64 host (per `.agent/NEXT.md`). Nothing is claimed as executed that was not.

## Decisions

- **PHP runtime = one statically-linked `php` binary, pinned by sha256**, added as a single
  approved image input exactly like `busybox`/`init`/`guest-bridge`. This preserves the
  minimal, byte-reproducible, single-file-inventory property the project showcases and
  avoids pulling a web of shared libraries into the guest. The binary and the two fixture
  scripts are placed under the existing `bin/` directory, so **`DIRS` is unchanged** and the
  minimal/bridge images (issues 010–016) stay byte-identical aside from the additive
  `app.rs` change to the shared fixture binary.
- The PHP input is validated **structurally** in `recipe.rs` (ELF magic + size bound, like
  `with_bridge`); the exact upstream sha256 pin lives in `tests/kvm/artifacts.json` and is
  enforced in the **prepare-script layer** (`scripts/kvm/prepare_rce.py`) on the KVM host.
  The pin was first a `PENDING-KVM-HOST-VERIFICATION` placeholder. It is now a **candidate**
  pin for static-php-cli `php-8.3.32-cli-linux-x86_64` (archive sha256 `d7ff2bc4…50fe`,
  member `php` sha256 `87c903e5…e156`), computed from a single download and confirmed to be
  a static x86-64 ELF with no `PT_INTERP`/`PT_DYNAMIC`. The member is `php`, not `./php`, and
  the URL is the storage backend behind `dl.static-php.dev`, which returns 403 to the
  Python-urllib user agent. The pin still MUST be independently re-verified by a maintainer
  before the evidence is accepted. A mismatch fails closed: no image is built from an
  unverified artifact.
- The guest app gains additive PHP fixture modes via the existing opcode-7 control channel:
  `php-vuln`, `php-safe`, `php-off`, `sentinel` (read `/scratch/rce-sentinel`) and
  `sentinel-reset`. In a PHP mode the app spawns `/bin/php /bin/<fixture>.php` with the
  ingress request body on stdin, under a hard deadline, and returns bounded stdout as the
  app reply (and thus the HTTP response body). All prior echo/hostile-reply behaviour is
  preserved unchanged.
- **Vulnerable fixture** (`vuln.php`): passes attacker-controlled request body to `eval()`
  — a classic unsanitised PHP code-execution RCE needing only PHP core (no `/bin/sh`). **Patched fixture** (`safe.php`): treats the
  body strictly as inert data (length/echo only), never executes it, never writes the
  sentinel.
- **RCE proof**: the harness generates a fresh random nonce per run; the exploit body both
  writes the nonce to `/scratch/rce-sentinel` and echoes it. RCE is accepted only when the
  HTTP response body equals the nonce AND the control-channel sentinel read equals the nonce.
  Because the nonce is unpredictable and guest-local, a match can only arise from real
  in-guest execution. The patched fixture must fail both checks.
- **Only-local-fixture**: the harness drives exclusively the host-established loopback
  ingress address of the locally launched instance (asserted `127.0.0.1`, as in issue 015);
  there is no field through which an external or third-party target can be supplied, and the
  exploit payload carries no destination. No outbound/containment claim is made here (that is
  #18).

## Discoveries

`recipe.rs`, the image builder, `app.rs` and `bridge-fixture.rs` are all
`#[cfg(target_os = "linux")]`, so on macOS cargo does not type-check them; only `cargo fmt`
(which parses every module) and the non-gated `protocol` crate are verifiable in this
workspace. The `protocol` `AppRequest`/`AppReply` schema (`version`, `body ≤ 128`) is reused
unchanged, so the exploit command and its echoed nonce must each fit in 128 bytes. The
bridge-fixture binary is shared by the bridge image; the additive `app.rs` change alters its
bytes and therefore the rebuilt `bridge-root.ext4`/`rce-root.ext4` digests, which is
tolerated by the prepare-scripts' rebuild-and-repin model (no frozen hash is committed).

## Implementation Plan

1. `crates/guest-image/src/recipe.rs`: optional `with_app(php, vuln, safe)` inputs under
   `bin/` (ELF+size for php; `<?php` prefix + size for scripts); extend `files()`, inventory
   count and `verify_image`; add unit tests. `guest-image.rs` CLI accepts the extra inputs.
2. `crates/guest-bridge/src/bin/bridge-fixture/app.rs`: additive PHP fixture modes +
   sentinel controls; spawn `/bin/php` with bounded output and a hard deadline.
3. `tests/kvm/php/vuln.php`, `tests/kvm/php/safe.php`: the vulnerable and patched fixtures.
4. `tests/kvm/artifacts.json`: `php` entry (version/url + placeholder pin).
5. `scripts/kvm/prepare_rce.py`: download+verify the pinned php, build and twice-verify the
   `rce-root.ext4` image variant; `verify()` for the harness.
6. `tests/kvm/issue_017.py`: ingress-driven exploit harness (positive RCE, negative control,
   only-local-fixture, bounds), modelled on `issue_015.py`, writing `issue017-report.json`.
7. `justfile`: add the prepare and test steps to `prepare-kvm`/`test-kvm`.
8. `docs/evidence/017.md`: contract, scenarios, prerequisites and honest status; runtime
   result section marked PENDING until executed on the KVM host.

## Verification

On disposable hosted Linux x86_64 KVM (root, cgroup v2, jailer): fill and re-verify the php
pin, then `just check`, `just deps`, repository lint, `just prepare-kvm` and
`python3 tests/kvm/issue_017.py`. The harness must show: vulnerable fixture yields a matching
nonce in both the HTTP response and the sentinel read; patched fixture yields neither and
writes no sentinel; only the loopback fixture address is contacted; bounds/timeouts hold;
guest lifetimes boot and clean up with read-only backing unchanged. Missing hardware, skips,
an unverified pin, a non-matching nonce, or any RCE on the patched fixture block completion.
In the macOS workspace only `cargo fmt --all -- --check` and `python3 -m py_compile` of the
new Python are runnable; those are reported as-is and are **not** security evidence.

## Security Impact

Introduces a deliberately exploitable PHP application **inside the disposable guest only**,
to produce a real, bounded, locally triggered RCE for containment testing. It adds no host
authority, no external network target, no credential and no production admission. The
attacker controls the nonce written to disposable guest scratch; this is the intended effect
and is destroyed with the instance. Adding a PHP interpreter enlarges guest attack surface
inside the VM — acceptable because INV-001 already assumes full guest compromise. Runtime
containment of this RCE (no escape, no outbound, read-only backing preserved) is asserted by
issues #18/#62, not here; this issue's runtime claims stay DECLARED/UNKNOWN until the KVM run.

## Rollback

Stop VMMs and ingress/gateway drivers, remove only owned sockets/jails/cgroups, discard the
isolated namespace, and confirm the O_RDONLY root backing digest is unchanged. The scratch
tmpfs (holding the sentinel) is destroyed with the instance; the attacker-written nonce is
not persisted anywhere else. Source rollback is ordinary branch deletion; no durable state,
credential or authority is created.

## Outcome

Branch and full implementation prepared in this macOS workspace with non-KVM checks only.
**Blocked for completion**: (1) the real KVM run of `issue_017.py` must execute on the hosted
Ubuntu x86_64 host, and (2) the `php` sha256 pin must be filled and independently verified
there. Evidence doc `docs/evidence/017.md` records the contract and marks runtime results
PENDING. Open one PR referencing #17; keep #17 open and `NEXT` on it until user review and
squash merge. Do not merge, deploy or start another issue.
