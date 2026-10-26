#!/usr/bin/env python3
"""Download pinned builder tools and orchestrate two Rust-controlled image builds."""

import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile

from prepare import ROOT, DEST, digest, member, verified_download

INPUTS = ['Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', 'tests/kvm/image-tools.json',
          'tests/kvm/artifacts.json', 'crates/guest-image/Cargo.toml',
          'crates/guest-image/src/lib.rs', 'crates/guest-image/src/recipe.rs',
          'crates/guest-image/src/bin/guest-image.rs',
          'crates/guest-image/src/bin/guest-image-probe.rs', 'scripts/kvm/prepare_image.py']


def inputs():
    return {name: digest((ROOT / name).read_bytes()) for name in INPUTS}


def verify():
    report = json.loads((DEST / 'image-prepared.json').read_text())
    if report['inputs'] != inputs() or report['root_sha256'][0] != report['root_sha256'][1]:
        raise RuntimeError('Stale or nonmatching controlled root rebuilds')
    if digest((DEST / 'root.ext4').read_bytes()) != report['root_sha256'][0]:
        raise RuntimeError('Root image checksum mismatch')
    return report


def main():
    DEST.mkdir(parents=True, exist_ok=True)
    (DEST / 'image-prepared.json').unlink(missing_ok=True)
    pins = json.loads((ROOT / 'tests/kvm/image-tools.json').read_text())
    tools = DEST / 'image-tools'
    tools.mkdir(exist_ok=True)
    (tools / 'lib').mkdir(exist_ok=True)
    archives = {}
    for name, pin in pins['packages'].items():
        package = DEST / (name + '.deb')
        verified_download(pin, package)
        archives[name] = subprocess.check_output(['dpkg-deb', '--fsys-tarfile', str(package)])
    for name, pin in pins['files'].items():
        data = member(archives[pin['package']], pin['member'])
        if digest(data) != pin['sha256']:
            raise RuntimeError('Builder member digest mismatch')
        (tools / name).write_bytes(data)
        (tools / name).chmod(0o755)
    upstream = json.loads((ROOT / 'tests/kvm/artifacts.json').read_text())
    if digest((DEST / 'busybox.deb').read_bytes()) != upstream['busybox']['sha256']:
        raise RuntimeError('BusyBox package checksum mismatch')
    busybox_archive = subprocess.check_output(['dpkg-deb', '--fsys-tarfile', str(DEST / 'busybox.deb')])
    busybox = DEST / 'image-busybox'
    busybox.write_bytes(member(busybox_archive, './usr/bin/busybox'))
    subprocess.run(['cargo', 'build', '--locked', '-p', 'sovereign-guest-image', '--bin', 'guest-image'], cwd=ROOT, check=True)
    subprocess.run(['cargo', 'build', '--locked', '-p', 'sovereign-guest-image', '--bin', 'guest-image-probe',
                    '--release', '--target', 'x86_64-unknown-linux-musl', '--config', 'profile.release.strip=true'], cwd=ROOT, check=True)
    builder = ROOT / 'target/debug/guest-image'
    init = ROOT / 'target/x86_64-unknown-linux-musl/release/guest-image-probe'
    records = []
    with tempfile.TemporaryDirectory(dir=DEST, prefix='image-build-') as directory:
        stage = Path(directory)
        for name in ['first', 'second']:
            output = stage / name
            subprocess.run([str(builder), 'build', str(tools), str(busybox), str(init), str(output)], check=True)
            records.append(json.loads((output / 'build.json').read_text()))
        if records[0]['root_sha256'] != records[1]['root_sha256']:
            raise RuntimeError('Independent controlled image rebuilds differ')
        staging = DEST / 'root.ext4.new'
        shutil.copyfile(stage / 'first/root.ext4', staging)
        staging.chmod(0o444)
        os.replace(staging, DEST / 'root.ext4')
    libraries = {}
    for tool in ['mke2fs', 'debugfs', 'e2fsck']:
        linked = subprocess.check_output(['ldd', str(tools / tool)], text=True,
                                         env=dict(os.environ, LD_LIBRARY_PATH=str(tools / 'lib')), timeout=10)
        for name in re.findall(r'(/[^\s]+)', linked):
            path = Path(name).resolve(strict=True)
            libraries[str(path)] = digest(path.read_bytes())
    manifest = dict(inputs=inputs(), builds=records, root_sha256=[r['root_sha256'] for r in records],
                    rustc=subprocess.check_output(['rustc', '--version'], text=True).strip(),
                    host_os=platform.freedesktop_os_release(), dynamic_library_sha256=libraries,
                    scope='two controlled rebuilds with pinned e2fsprogs; host loader/libc remain build inputs')
    (DEST / 'image-prepared.json').write_text(json.dumps(manifest, indent=2) + '\n')
    verify()
    print(json.dumps({'root_sha256': manifest['root_sha256']}))


if __name__ == '__main__':
    main()
