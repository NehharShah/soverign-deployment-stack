#!/usr/bin/env python3
"""Build a locked static test guest; bind its output to the current source inputs."""

import json
import os
import subprocess

from prepare import DEST, LOCK, ROOT, digest, initramfs, member

INPUTS = ['rust-toolchain.toml', 'tests/kvm/vsock-init.sh',
          'tests/kvm/vsock-guest/Cargo.toml', 'tests/kvm/vsock-guest/Cargo.lock',
          'tests/kvm/vsock-guest/src/main.rs', 'scripts/kvm/prepare.py',
          'scripts/kvm/prepare_vsock.py', 'Cargo.toml', 'Cargo.lock',
          'crates/transport/Cargo.toml', 'crates/transport/src/lib.rs',
          'crates/transport/src/frame.rs', 'crates/transport/src/ingress.rs', 'crates/transport/src/gateway.rs', 'crates/transport/src/http_fixture.rs', 'crates/transport/src/connector_fixture.rs', 'src/connector.rs', 'src/secret_egress.rs', 'src/alerter.rs', 'src/lib.rs', 'src/authority.rs', 'src/evidence.rs', 'crates/transport/src/endpoint.rs',
          'crates/transport/src/bin/transport-harness.rs',
          'crates/protocol/Cargo.toml', 'crates/protocol/src/lib.rs', 'crates/protocol/src/frame.rs', 'crates/protocol/src/ingress.rs']


def input_hashes():
    return {name: digest((ROOT / name).read_bytes()) for name in INPUTS}


def verify():
    manifest = json.loads((DEST / 'vsock-prepared.json').read_text())
    if manifest['inputs'] != input_hashes():
        raise RuntimeError('Vsock guest was prepared from different source inputs')
    for name, expected in manifest['outputs'].items():
        if digest((DEST / name).read_bytes()) != expected:
            raise RuntimeError('Vsock guest output checksum mismatch: ' + name)
    if set(manifest['outputs']) != {'vsock-initramfs.cpio', 'vsock-fixture', 'transport-harness'}:
        raise RuntimeError('Missing vsock build output')
    return manifest


def main():
    DEST.mkdir(parents=True, exist_ok=True)
    (DEST / 'vsock-prepared.json').unlink(missing_ok=True)
    target = ROOT / 'target/vsock-fixture'
    subprocess.run(['cargo', 'build', '--locked', '-p', 'sovereign-transport',
                    '--bin', 'transport-harness', '--target-dir', str(ROOT / 'target')], cwd=ROOT, check=True)
    subprocess.run(['cargo', 'build', '--locked', '--release', '--target', 'x86_64-unknown-linux-musl',
                    '--manifest-path', str(ROOT / 'tests/kvm/vsock-guest/Cargo.toml'),
                    '--target-dir', str(target)], check=True)
    binary = (target / 'x86_64-unknown-linux-musl/release/sovereign-vsock-fixture').read_bytes()
    pins = json.loads(LOCK.read_text())
    if digest((DEST / 'busybox.deb').read_bytes()) != pins['busybox']['sha256']:
        raise RuntimeError('BusyBox package checksum mismatch')
    archive = subprocess.check_output(['dpkg-deb', '--fsys-tarfile', str(DEST / 'busybox.deb')])
    busybox = member(archive, './usr/bin/busybox')
    image = initramfs(busybox, (ROOT / 'tests/kvm/vsock-init.sh').read_bytes(),
                     [('bin/vsock-fixture', binary)])
    outputs = {'vsock-fixture': binary, 'vsock-initramfs.cpio': image,
               'transport-harness': (ROOT / 'target/debug/transport-harness').read_bytes()}
    for name, data in outputs.items():
        staging = DEST / (name + '.tmp')
        staging.write_bytes(data)
        os.replace(staging, DEST / name)
    (DEST / 'transport-harness').chmod(0o755)
    host_target = next(line.removeprefix('host: ') for line in
                       subprocess.check_output(['rustc', '-vV'], text=True).splitlines() if line.startswith('host: '))
    manifest = dict(inputs=input_hashes(), outputs={name: digest(data) for name, data in outputs.items()},
                    rustc=subprocess.check_output(['rustc', '--version'], text=True).strip(),
                    targets=dict(guest='x86_64-unknown-linux-musl', host=host_target),
                    status='locally built Rust host driver and test-only guest fixture')
    (DEST / 'vsock-prepared.json').write_text(json.dumps(manifest, indent=2) + '\n')
    verify()
    print(json.dumps(manifest))


if __name__ == '__main__':
    main()
