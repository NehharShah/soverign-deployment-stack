#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo deny --locked --workspace check
cargo audit --file Cargo.lock
cargo deny --locked --manifest-path tests/kvm/vsock-guest/Cargo.toml --config tests/kvm/vsock-guest/deny.toml check
cargo audit --file tests/kvm/vsock-guest/Cargo.lock
cargo deny --locked --manifest-path tests/research/cedar-eval/Cargo.toml --config tests/research/cedar-eval/deny.toml check
cargo audit --file tests/research/cedar-eval/Cargo.lock
