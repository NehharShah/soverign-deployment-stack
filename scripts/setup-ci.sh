#!/usr/bin/env bash
# Repository linters are Linux x86_64 tools, isolated from the Rust application.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ "$(uname -s)/$(uname -m)" == Linux/x86_64 ]] || {
    echo 'Repository lint setup requires Linux x86_64.' >&2
    exit 1
}
mkdir -p .local/ci/bin
archive_dir=$(mktemp -d)
trap 'rm -rf "$archive_dir"' EXIT
install_archive() {
    local url="$1" checksum="$2" member="$3" binary="$4"
    curl --fail --silent --show-error --location --retry 3 "$url" -o "$archive_dir/tool.tar.gz"
    printf '%s  %s\n' "$checksum" "$archive_dir/tool.tar.gz" | sha256sum --check --strict
    tar -xOf "$archive_dir/tool.tar.gz" "$member" > ".local/ci/bin/$binary"
    chmod +x ".local/ci/bin/$binary"
}
install_archive \
    https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz \
    8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8 \
    actionlint actionlint
install_archive \
    https://github.com/koalaman/shellcheck/releases/download/v0.11.0/shellcheck-v0.11.0.linux.x86_64.tar.gz \
    b7af85e41cc99489dcc21d66c6d5f3685138f06d34651e6d34b42ec6d54fe6f6 \
    shellcheck-v0.11.0/shellcheck shellcheck
install_archive \
    https://github.com/rvben/rumdl/releases/download/v0.3.0/rumdl-v0.3.0-x86_64-unknown-linux-musl.tar.gz \
    6c90c398f04c11a09dcbd2da08bdaa6d53d9b14393e3cd32dbdf4da5620eec5c \
    rumdl rumdl
