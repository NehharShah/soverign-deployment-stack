#!/usr/bin/env python3
"""Build Rust bridge/host fixtures and an explicit closed ext4 guest image."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from prepare import DEST, ROOT, digest
from prepare_image import INPUTS as IMAGE_INPUTS
from prepare_vsock import INPUTS as TRANSPORT_INPUTS

INPUTS = sorted(set(IMAGE_INPUTS + TRANSPORT_INPUTS + ['scripts/kvm/prepare_bridge.py',
    'crates/guest-bridge/Cargo.toml', 'crates/guest-bridge/src/lib.rs',
    'crates/guest-bridge/src/main.rs', 'crates/guest-bridge/src/bin/bridge-fixture/app.rs', 'crates/guest-bridge/src/bin/bridge-fixture.rs']))


def inputs():
    return {name: digest((ROOT / name).read_bytes()) for name in INPUTS}


def verify():
    report = json.loads((DEST / 'bridge-prepared.json').read_text())
    if report['inputs'] != inputs() or report['builds'][0] != report['builds'][1]:
        raise RuntimeError('Stale or mismatched bridge build')
    for name, expected in report['outputs'].items():
        if digest((DEST / name).read_bytes()) != expected:
            raise RuntimeError('Bridge output checksum mismatch')
    if set(report['outputs']) != {'bridge-root.ext4', 'bridge-transport-harness'}:
        raise RuntimeError('Missing bridge build output')
    return report


def main():
    (DEST / 'bridge-prepared.json').unlink(missing_ok=True)
    source_inputs = inputs()
    # Rebuild every executable used here; never stamp current source hashes on a cached driver.
    subprocess.run(['cargo', 'build', '--locked', '-p', 'sovereign-transport', '--bin', 'transport-harness'], cwd=ROOT, check=True)
    host_binary = (ROOT / 'target/debug/transport-harness').read_bytes()
    subprocess.run(['cargo', 'build', '--locked', '-p', 'sovereign-guest-image', '--bin', 'guest-image'], cwd=ROOT, check=True)
    subprocess.run(['cargo', 'build', '--locked', '-p', 'sovereign-guest-bridge', '--bins',
                    '--release', '--target', 'x86_64-unknown-linux-musl',
                    '--config', 'profile.release.strip=true'], cwd=ROOT, check=True)
    binary = ROOT / 'target/x86_64-unknown-linux-musl/release'
    records = []
    with tempfile.TemporaryDirectory(dir=DEST, prefix='bridge-build-') as directory:
        stage = Path(directory)
        for name in ['first', 'second']:
            output = stage / name
            subprocess.run([str(ROOT / 'target/debug/guest-image'), 'build', str(DEST / 'image-tools'),
                            str(DEST / 'image-busybox'), str(binary / 'bridge-fixture'), str(output),
                            str(binary / 'sovereign-guest-bridge')], check=True)
            records.append(json.loads((output / 'build.json').read_text()))
        if records[0] != records[1]:
            raise RuntimeError('Controlled bridge image rebuilds differ')
        staging = DEST / 'bridge-root.ext4.new'
        shutil.copyfile(stage / 'first/root.ext4', staging)
        staging.chmod(0o444)
        os.replace(staging, DEST / 'bridge-root.ext4')
    if inputs() != source_inputs:
        raise RuntimeError('Source inputs changed during bridge preparation')
    host_staging = DEST / 'bridge-transport-harness.new'
    host_staging.write_bytes(host_binary)
    host_staging.chmod(0o755)
    os.replace(host_staging, DEST / 'bridge-transport-harness')
    report = dict(inputs=source_inputs, builds=records,
                  builder_sha256=digest((ROOT / 'target/debug/guest-image').read_bytes()),
                  outputs={name: digest((DEST / name).read_bytes()) for name in ['bridge-root.ext4', 'bridge-transport-harness']},
                  rustc=subprocess.check_output(['rustc', '--version'], text=True).strip(),
                  scope='controlled bridge image and fixtures, not production admission')
    (DEST / 'bridge-prepared.json').write_text(json.dumps(report, indent=2) + '\n')
    verify()
    print(json.dumps(dict(outputs=report['outputs'], builds=records)))


if __name__ == '__main__':
    main()
