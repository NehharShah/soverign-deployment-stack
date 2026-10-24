#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
command -v rustup >/dev/null || { echo 'Install Rustup from https://rustup.rs with normal TLS/checksum verification, then rerun.' >&2; exit 1; }
python3 -c 'import sys; assert sys.version_info >= (3, 11), "Python 3.11+ required"'
command -v cc >/dev/null || { echo 'A C linker is required.' >&2; exit 1; }
rustup toolchain install 1.99.1 --profile minimal --component rustfmt,clippy
install_tool() {
    local crate="$1" version="$2" binary="$3"
    if command -v "$binary" >/dev/null && "$binary" --version | head -n 1 | grep -Fq " $version"; then
        return
    fi
    cargo +1.99.1 install --locked --jobs "${SOVEREIGN_BUILD_JOBS:-3}" "$crate" --version "$version"
}
install_tool just 1.59.0 just
install_tool cargo-deny 0.20.2 cargo-deny
install_tool cargo-audit 0.22.2 cargo-audit
cargo +1.99.1 fetch --locked
