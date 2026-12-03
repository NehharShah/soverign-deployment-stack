# Dependency and supply-chain hardening policy

Work item **081**. Unreviewed dependencies and stale tooling can
weaken the trusted components independently of application code
(INV-004/005: no untrusted input permits operation — a dependency is
untrusted input to the build). Status (INV-014): the POLICY and the
gates are ENFORCED (running in `./scripts/check.sh`/`just deps` and
CI); future advisories' specifics are UNKNOWN until published; any
documented exception is measured, version-scoped and re-reviewed.

## Pins: exact, reviewed

- Every direct dependency in the root `Cargo.toml` is pinned EXACTLY
  (`=x.y.z`). An engine/dependency bump is a REVIEWED DIFF, never a
  routine update — the compiler, the HTTP parser, the HTTP runtime
  and the cryptographic pairings all carry pinned exacts with a
  written reason comment.
- Workspace member crates reference each other with `version =
  "=0.0.1"` path deps (no wildcard — the cargo-deny wildcard ban is
  set to "deny" and CI runs `just deps`).
- No new external crate enters without its pin, its license check and
  its review note.

## Allowed sources

- crates.io ONLY (`[sources] unknown-registry = "deny"` in
  deny.toml); no git dependencies anywhere in the workspace
  (`unknown-git = "deny"`, `allow-git = []`).
- The research crates (tests/research/*) are cargo-ISOLATED: each has
  its own `[workspace]` table, its own deny.toml and its own
  Cargo.lock, audited by the same `scripts/dependencies.sh` gates.
  The Kani spike (#080) is additionally pinned OUT of the root
  workspace by the acceptance suite.
- The guest crates (crates/transport etc.) are workspace members, so
  their dependencies resolve through the SAME audited Cargo.lock.

## Licenses

- Allowed: Apache-2.0, MIT, BSD-3-Clause (the Cargo.toml levels), plus
  per-crate exceptions — each exception carries its written reason
  (unicode-ident, unicode-normalization, ar_archive_writer's
  LLVM-exception, foldhash). All are OSI-approved; none copyleft
  (deny.toml `[licenses]`).
- An UNAPPROVED license fails `just deps` — CI blocks on it.

## Advisory handling

- `cargo audit` runs on the workspace AND the isolated crates' locks
  in every `just deps`/CI gate, with `--deny warnings`: a yanked
  crate, an unmaintained advisory or a vulnerability FAILS the gate
  (recorded exceptions carry their measured reason — the
  RUSTSEC-2026-0543 ignore is passed to the audit per-lockfile, and
  the known yanked occupant pin-project-lite was UPGRADED out of the
  locks by this work item rather than ignored).
- An advisory is IGNORED only with: the RUSTSEC id, the measured
  reason it does not apply, the version scoping, and the
  re-review-on-bump commitment (the RUSTSEC-2026-0543 chrono ignore is
  the template: measured removability, exact pin, revisit commitment).
- A NEW advisory for a pinned crate FAILS CI (the known-advisory
  fixture: the RUSTSEC-2026-0543 record is present in the file and
  exercised by every audit run — the fixture that proves the gate is
  live).

## Tool-update process

- `just deps` runs: cargo-deny (advisories/bans/licenses/sources),
  cargo-audit, and the isolated crates' gates, IN THAT ORDER, with
  `--locked` (the lockfile is the reviewed artifact).
- Dependency updates land as reviewed diffs touching Cargo.toml AND
  Cargo.lock; a bare Cargo.toml-only change fails the `--locked` gates.
- The toolchain is pinned by rust-toolchain.toml; a toolchain bump is
  a reviewed diff.

## TLS/checksum posture (the override ban)

- NO `.cargo/config.toml` exists in the repo (pinned by the
  acceptance suite): no TLS/certificate, no checksum
  override, no registry replacement, no net offline/online trickery.
- crates.io TLS stays the cargo default; checksums stay in the
  audited Cargo.lock (checksums are not stripped).

## CI ordering (the failure path)

`./scripts/check.sh` (fmt/clippy/tests/docs) → `just deps`
(deny+audit — advisories, bans, licenses, sources) — a known-advisory
or unapproved license or a source substitution fails LAST so the
application signal arrives first, and the failure BLOCKS the merge
(invoked in CI before artifact publication).
