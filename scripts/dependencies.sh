#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo deny --locked --workspace check
# The root lock fails on VULNERABILITIES; the two measured warnings
# (the 0543 chrono advisory and the single yanked pin-project-lite
# occupant) are recorded in deny.toml/audit.toml with their reasons —
# a NEW advisory or a FURTHER yanked crate still fails, via the
# warning-count fixture in tests/issue_081.rs.
# The -c/-D pairing: the advisory-db ignore list lives in audit.toml
# (mirroring deny.toml's measured reason); --deny fails on everything
# else, including the yanked inventory beyond the recorded one.
cargo audit --file Cargo.lock --ignore RUSTSEC-2026-0543 -D warnings

cargo deny --locked --manifest-path tests/kvm/vsock-guest/Cargo.toml --config tests/kvm/vsock-guest/deny.toml check
cargo audit --file tests/kvm/vsock-guest/Cargo.lock --ignore RUSTSEC-2026-0543 -D warnings

cargo deny --locked --manifest-path tests/research/cedar-eval/Cargo.toml --config tests/research/cedar-eval/deny.toml check
cargo audit --file tests/research/cedar-eval/Cargo.lock --ignore RUSTSEC-2026-0543 -D warnings

