#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo deny --locked --workspace check
# Advisory handling is HONEST at audit level: -D warnings makes every
# unmaintained/yanked finding DENY-level, and the only tolerated id is
# the one mirrored from deny.toml's reasoned [advisories].ignore
# record (RUSTSEC-2026-0543, measured + version-scoped + re-reviewed
# on bump). A NEW advisory or a re-entered yanked crate fails here.
# tests/issue_081.rs asserts the union of the --ignore flag set EQUALS
# the deny.toml record set (both directions) — the vsock-guest lock is
# chrono-free, so its flag is a no-op carried for set-mirroring
# uniformity.
cargo audit --file Cargo.lock --ignore RUSTSEC-2026-0543 -D warnings
cargo deny --locked --manifest-path tests/kvm/vsock-guest/Cargo.toml --config tests/kvm/vsock-guest/deny.toml check
cargo audit --file tests/kvm/vsock-guest/Cargo.lock --ignore RUSTSEC-2026-0543 -D warnings
cargo deny --locked --manifest-path tests/research/cedar-eval/Cargo.toml --config tests/research/cedar-eval/deny.toml check
cargo audit --file tests/research/cedar-eval/Cargo.lock --ignore RUSTSEC-2026-0543 -D warnings
