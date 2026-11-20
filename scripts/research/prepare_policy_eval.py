#!/usr/bin/env python3
"""Download the pinned OPA binary for the issue-021 policy-engine comparison.

The pin is verified twice: against the sha256 recorded here AND against the
checksum OPA publishes for the same release asset, so a replaced binary cannot
pass by matching only one source. Cedar needs no download: the evaluator is the
pinned cedar-policy crate resolved by the separate Cargo.lock of
tests/research/cedar-eval.
"""

import hashlib
import json
import platform
import subprocess
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEST = ROOT / 'target' / 'research'

OPA_VERSION = 'v1.22.4'
# Recorded from the upstream .sha256 assets of the v1.22.4 release; the script
# re-verifies against those assets at download time.
PINS = {
    'darwin_arm64': 'e6dfa065844e3a1553d665ccc4a2c0a25d1ca3925f6ed8fbaf0fa1ec2060d2a5',
    'linux_amd64': '35e3b352e715e80624ead6c89930d8585f6f7d94cdc409eb2a9fe36620dcccba',
}
BASE = f'https://github.com/open-policy-agent/opa/releases/download/{OPA_VERSION}'


def asset_suffix():
    machine = 'arm64' if platform.machine() in ('arm64', 'aarch64') else 'amd64'
    system = 'darwin' if sys.platform == 'darwin' else 'linux'
    key = f'{system}_{machine}'
    if key not in PINS:
        raise RuntimeError(f'no pinned OPA asset for {key}')
    return key


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def main():
    DEST.mkdir(parents=True, exist_ok=True)
    key = asset_suffix()
    binary_url = f'{BASE}/opa_{key}_static'
    checksum_url = f'{binary_url}.sha256'
    with urllib.request.urlopen(binary_url, timeout=120) as response:
        binary = response.read(256 * 1024 * 1024)
    with urllib.request.urlopen(checksum_url, timeout=60) as response:
        published = response.read().decode().split()[0]
    recorded = PINS[key]
    observed = sha256(binary)
    if observed != recorded or published != recorded:
        raise RuntimeError(
            f'OPA checksum mismatch for {key}: recorded {recorded[:16]}..., '
            f'published {published[:16]}..., computed {observed[:16]}...; refusing'
        )
    target = DEST / 'opa'
    target.write_bytes(binary)
    target.chmod(0o755)
    version = subprocess.check_output([str(target), 'version'], text=True).splitlines()[0]
    print(json.dumps({'opa': str(target), 'version': version,
                      'sha256': observed, 'asset': key, 'upstream_checksum_match': True}))


if __name__ == '__main__':
    try:
        main()
    except (OSError, RuntimeError) as error:
        print(f'POLICY ENGINE PREPARATION FAILED: {error!r}', file=sys.stderr)
        sys.exit(1)
