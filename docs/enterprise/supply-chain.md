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
  (`=x.y.z`) — no lenient spec is disclosed: the #081 review found
  the three caret-shaped shorthand specs (sha2, serde, serde_json)
  and they were closed as exact pins with the structural scan over
  every entry in every dependency section. An engine/dependency bump
  is a REVIEWED DIFF, never a routine update — the compiler, the
  HTTP parser, the HTTP runtime and the cryptographic pairings all
  carry pinned exacts with a written reason comment.
- Workspace member crates reference each other with `version =
  "=0.0.1"` path deps (no wildcard — the cargo-deny wildcard ban is
  set to "deny" and CI runs `just deps`).
- The member crates' own EXTERNAL dependencies carry the same exact
  pins (the member `serde` specs were closed from caret `1.0.228` to
  the exact `=1.0.229` with the root's pin — the workspace lockfile
  is single, so a lenient member spec would be a silent bump path).
- No new external crate enters without its pin, its license check and
  its review note.

## No source substitution

- NO `[patch.*]` or `[replace]` table may exist in ANY manifest (root,
  members, isolated crates) — the pins are resolved through the audited
  Cargo.lock; a patch/replace table redirects a crate's source around
  the audited lockfile and is a source substitution. Pinned structurally
  by the exact-pin scanner and refused in any dotted position
  (target-scoped patch tables included).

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
  in every `just deps`/CI gate, WITH `-D warnings`: every
  advisory-class finding carries a denial, so a yanked crate or a
  new unmaintained/upstream-advisory report FAILS the gate rather
  than warning past it. (The vsock-guest lock is chrono-free, so its
  ignore flag is a no-op carried for set-mirroring uniformity.)
- An advisory is IGNORED only with: the RUSTSEC id, the measured
  reason it does not apply, the version scoping, and the
  re-review-on-bump commitment (the RUSTSEC-2026-0543 chrono ignore,
  applying where chrono resolves — the workspace and cedar-eval
  trees — is the template: measured removability, exact pin, revisit
  commitment). The record lives in deny.toml
  `[advisories].ignore`, and every `cargo audit` invocation mirrors
  the record set with explicit `--ignore` flags —
  `tests/issue_081.rs` asserts the flag set and the record set are
  EQUAL in both directions (a flag without a reasoned record, or a
  record without its gate flags, both fail).
- A NEW advisory for a pinned crate FAILS CI (the known-advisory
  fixture: the RUSTSEC-2026-0543 record is present in deny.toml and
  re-armed at every audit run — the fixture that proves the gate is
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
- The pin covers BOTH filename spellings cargo honors
  (`.cargo/config` and `.cargo/config.toml`) and walks every
  directory including nested dot-dirs, so a nested `.cargo` escapes
  nothing. A SYMLINKED `.cargo` (or a symlinked config under one) is
  refused outright — the release review demonstrated it as a complete
  registry-replacement/TLS surface invisible to an un-following scan.
- Scope, stated honestly: a host-level `CARGO_HOME` config is
  OUTSIDE the repository — environment, not a file the diff can
  smuggle in — and is therefore disclosed here rather than claimed
  scanned. The repo-local surface (the only thing a merge can add)
  is fully covered.
- crates.io TLS stays the cargo default; checksums stay in the
  audited Cargo.lock (checksums are not stripped).

## CI blocking (the failure path)

Locally the two gates are SEPARATE: `./scripts/check.sh`
(fmt/clippy/tests/doc) does not run `just deps` (deny+audit —
advisories, bans, licenses, sources); the dependency gates are
invoked on their own in the issue verification. In CI the picture is
the same and blocking: the workflow runs the dependency gates as
their own required job and the delivery job requires BOTH, so a
known-advisory or unapproved license or source substitution BLOCKS
the merge (the failure BLOCKS the merge).
