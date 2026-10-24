#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
[[ "$(uname -s)/$(uname -m)" == Linux/x86_64 ]] || {
    echo 'Artifact packaging currently supports Linux x86_64 only.' >&2
    exit 1
}
cargo build --locked --workspace --all-targets --all-features --release
commit=$(git rev-parse HEAD)
package="sovereign-linux-x86_64-$commit"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/$package" target/dist
cp target/release/sovereign README.md LICENSE "$stage/$package/"
{
    printf 'commit=%s\n' "$commit"
    rustc --version
    cargo --version
    printf 'platform=linux-x86_64\nstatus=development-build\n'
} > "$stage/$package/BUILD.txt"
tar -czf "target/dist/$package.tar.gz" -C "$stage" "$package"
(
    cd target/dist
    sha256sum "$package.tar.gz" > SHA256SUMS
    sha256sum --check --strict SHA256SUMS
)
mkdir "$stage/extracted"
tar -xzf "target/dist/$package.tar.gz" -C "$stage/extracted"
binary="$stage/extracted/$package/sovereign"
"$binary" --help | grep -F 'Usage: sovereign'
version=$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["package"]["version"])')
[[ "$("$binary" --version)" == "sovereign $version" ]]
status=0
"$binary" deploy > "$stage/stdout" 2> "$stage/stderr" || status=$?
[[ "$status" == 2 && ! -s "$stage/stdout" ]]
grep -F 'unsupported command' "$stage/stderr"
printf 'Verified artifact: target/dist/%s.tar.gz\n' "$package"
