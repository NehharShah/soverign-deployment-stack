#!/usr/bin/env python3
"""Build the issue-017 guest image: the bridge fixture plus a pinned static PHP
interpreter and its vulnerable/patched scripts. Python only orchestrates; Rust owns
the reproducible image recipe. The PHP artifact is checksum-pinned exactly like
BusyBox, so an unverified interpreter can never reach a built image.
"""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from prepare import DEST, ROOT, digest, member, verified_download
from prepare_bridge import INPUTS as BRIDGE_INPUTS, verify as verify_bridge

PHP_SCRIPTS = ['tests/kvm/php/vuln.php', 'tests/kvm/php/safe.php']
INPUTS = sorted(set(BRIDGE_INPUTS + ['scripts/kvm/prepare_rce.py'] + PHP_SCRIPTS))


def inputs():
    return {name: digest((ROOT / name).read_bytes()) for name in INPUTS}


PT_DYNAMIC, PT_INTERP = 2, 3


def require_static_x86_64_elf(binary):
    """Structural check performed by this repository, independent of any checksum
    list: the guest has no dynamic loader or shared libraries, so the interpreter
    must be a little-endian 64-bit x86-64 ELF with no PT_INTERP or PT_DYNAMIC."""
    if len(binary) < 64 or binary[:4] != b'\x7fELF' or binary[4] != 2 or binary[5] != 1:
        raise RuntimeError('PHP interpreter is not a little-endian 64-bit ELF')
    if int.from_bytes(binary[18:20], 'little') != 0x3E:
        raise RuntimeError('PHP interpreter is not x86-64')
    phoff = int.from_bytes(binary[32:40], 'little')
    phentsize = int.from_bytes(binary[54:56], 'little')
    phnum = int.from_bytes(binary[56:58], 'little')
    if phentsize < 56 or phnum == 0 or phoff + phentsize * phnum > len(binary):
        raise RuntimeError('PHP interpreter has invalid program headers')
    kinds = {int.from_bytes(binary[phoff + i * phentsize:phoff + i * phentsize + 4], 'little')
             for i in range(phnum)}
    if kinds & {PT_INTERP, PT_DYNAMIC}:
        raise RuntimeError('PHP interpreter is dynamically linked')


def pinned_php():
    """Download, checksum and extract the pinned static PHP CLI binary.

    Fails closed: a wrong or placeholder pin, a changed archive or member, or a
    dynamically linked or non-x86-64 interpreter raises before any image is built."""
    pins = json.loads((ROOT / 'tests/kvm/artifacts.json').read_text())['php']
    archive = verified_download(pins, DEST / 'php.tar.gz')
    binary = member(archive, pins['member'])
    if digest(binary) != pins['member_sha256']:
        raise RuntimeError('PHP interpreter member checksum mismatch')
    require_static_x86_64_elf(binary)
    staged = DEST / 'php'
    tmp = DEST / 'php.new'
    tmp.write_bytes(binary)
    tmp.chmod(0o755)
    os.replace(tmp, staged)
    return digest(binary)


def verify():
    bridge = verify_bridge()
    report = json.loads((DEST / 'rce-prepared.json').read_text())
    if report['inputs'] != inputs() or report['bridge_outputs'] != bridge['outputs']:
        raise RuntimeError('Stale RCE inputs or bridge image')
    if report['builds'][0] != report['builds'][1]:
        raise RuntimeError('Controlled RCE image rebuilds differ')
    if report['php_sha256'] != digest((DEST / 'php').read_bytes()):
        raise RuntimeError('PHP interpreter checksum mismatch')
    if digest((DEST / 'rce-root.ext4').read_bytes()) != report['outputs']['rce-root.ext4']:
        raise RuntimeError('RCE image checksum mismatch')
    if set(report['outputs']) != {'rce-root.ext4'}:
        raise RuntimeError('Missing RCE build output')
    return report


def main():
    (DEST / 'rce-prepared.json').unlink(missing_ok=True)
    bridge = verify_bridge()
    source_inputs = inputs()
    php_sha256 = pinned_php()
    # Rebuild every executable here; never stamp current source hashes on a cache.
    subprocess.run(['cargo', 'build', '--locked', '-p', 'sovereign-guest-image', '--bin', 'guest-image'], cwd=ROOT, check=True)
    subprocess.run(['cargo', 'build', '--locked', '-p', 'sovereign-guest-bridge', '--bins',
                    '--release', '--target', 'x86_64-unknown-linux-musl',
                    '--config', 'profile.release.strip=true'], cwd=ROOT, check=True)
    binary = ROOT / 'target/x86_64-unknown-linux-musl/release'
    records = []
    with tempfile.TemporaryDirectory(dir=DEST, prefix='rce-build-') as directory:
        stage = Path(directory)
        for name in ['first', 'second']:
            output = stage / name
            subprocess.run([str(ROOT / 'target/debug/guest-image'), 'build', str(DEST / 'image-tools'),
                            str(DEST / 'image-busybox'), str(binary / 'bridge-fixture'), str(output),
                            str(binary / 'sovereign-guest-bridge'), str(DEST / 'php'),
                            str(ROOT / 'tests/kvm/php/vuln.php'), str(ROOT / 'tests/kvm/php/safe.php')], check=True)
            records.append(json.loads((output / 'build.json').read_text()))
        if records[0] != records[1]:
            raise RuntimeError('Controlled RCE image rebuilds differ')
        staging = DEST / 'rce-root.ext4.new'
        shutil.copyfile(stage / 'first/root.ext4', staging)
        staging.chmod(0o444)
        os.replace(staging, DEST / 'rce-root.ext4')
    if inputs() != source_inputs:
        raise RuntimeError('Source inputs changed during RCE preparation')
    report = dict(inputs=source_inputs, bridge_outputs=bridge['outputs'], builds=records,
                  php_sha256=php_sha256,
                  outputs={'rce-root.ext4': digest((DEST / 'rce-root.ext4').read_bytes())},
                  rustc=subprocess.check_output(['rustc', '--version'], text=True).strip(),
                  scope='controlled deliberately-vulnerable PHP guest image, not production admission')
    (DEST / 'rce-prepared.json').write_text(json.dumps(report, indent=2) + '\n')
    verify()
    print(json.dumps(dict(outputs=report['outputs'], php_sha256=php_sha256, builds=records)))


if __name__ == '__main__':
    main()
