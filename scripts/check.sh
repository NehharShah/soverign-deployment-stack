#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-targets --all-features
cargo test --locked --workspace --all-features --doc
RUSTDOCFLAGS='-D warnings' cargo doc --locked --workspace --all-features --no-deps
if [[ "$(uname -s)" == Linux ]]; then
    cargo build --locked -p sovereign-transport --bin transport-harness
    cargo fmt --manifest-path tests/kvm/vsock-guest/Cargo.toml -- --check
    cargo clippy --locked --manifest-path tests/kvm/vsock-guest/Cargo.toml --all-targets -- -D warnings
    cargo fmt --manifest-path tests/research/cedar-eval/Cargo.toml -- --check
    cargo clippy --locked --manifest-path tests/research/cedar-eval/Cargo.toml --all-targets -- -D warnings
    python3 -m unittest discover -s tests/research -p 'test_*.py' -v
    python3 -m unittest discover -s tests/kvm -p 'test_*.py' -v
fi
