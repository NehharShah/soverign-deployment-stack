#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo deny --locked check
cargo audit --file Cargo.lock
