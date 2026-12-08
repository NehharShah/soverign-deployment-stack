#!/usr/bin/env python3
"""Obtainable-artifact probe and build lane for scenario P1 (php-cgi 5.4.1,
CGI SAPI) — issue #208, lane L2.

The probe has exactly two honest outcomes:

* a pinned, validated php-cgi binary with its shared-library inventory and
  digests recorded (the ldd-digest discipline of issue #12), or
* a structured ledger outcome — `X-PLATFORM` when the host cannot build it,
  `X-BUILD` when the build itself fails — which replaces the scenario per the
  benchmeth ledger rules. Nothing is ever skipped or approximated.

Python only orchestrates; the recipe and inventory validation stay in Rust
(`crates/guest-image`). On macOS this records `X-PLATFORM`; the Linux build
lane runs on the disposable hosted-KVM runner path.
"""

import json
import platform
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

from prepare import DEST, ROOT, digest, verified_download

PIN_KEY = 'php-cgi-5.4.1'
REPORT = DEST / 'php-cgi-artifact.json'

# Sized after the observed php-5.4.1 configure/make footprint (a few hundred MiB).
MAX_SOURCE_BYTES = 128 * 1024 * 1024
MAX_BINARY_BYTES = 64 * 1024 * 1024


def record(outcome, **fields):
    report = dict(scenario='P1', artifact='php-cgi-5.4.1', outcome=outcome, **fields)
    report['scope'] = ('private laboratory vulnerability reproduction; no runtime '
                       'authority and no production-admission claim is implied')
    DEST.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))
    return report


def ledger_outcome(reason, outcome):
    """Record a named replacement in the pilot ledger and return the outcome."""
    ledger = ROOT / 'docs/breach-atlas/PILOT_CANDIDATES.md'
    line = (f"\n### Ledger row for P1 ({outcome})\n\n"
            f"Recorded by `scripts/kvm/build_php_cgi.py`: {reason}\n")
    if ledger.is_file() and outcome not in ledger.read_text():
        with ledger.open('a') as handle:
            handle.write(line)
    return outcome


def require_x86_64_elf(binary):
    """Same structural check as prepare_rce.py, minus the static-only rule."""
    if len(binary) < 64 or binary[:4] != b'\x7fELF' or binary[4] != 2 or binary[5] != 1:
        raise RuntimeError('php-cgi is not a little-endian 64-bit ELF')
    if int.from_bytes(binary[18:20], 'little') != 0x3E:
        raise RuntimeError('php-cgi is not x86-64')


def library_inventory(binary_path):
    """The ldd-digest discipline of issue #12: every resolved shared library is
    recorded with its digest, or the inventory is empty for a static binary."""
    try:
        text = subprocess.run(['ldd', str(binary_path)], check=True, timeout=60,
                              capture_output=True, text=True).stdout
    except (subprocess.CalledProcessError, FileNotFoundError):
        return {}
    libraries = {}
    for line in text.splitlines():
        if ' => ' not in line or '(0x' not in line:
            continue
        resolved = line.split(' => ')[1].split(' (0x')[0].strip()
        if resolved.startswith('/') and Path(resolved).is_file():
            libraries[Path(resolved).name] = {
                'sha256': digest(Path(resolved).read_bytes()),
                'path': resolved,
            }
    return dict(sorted(libraries.items()))


def build_from_source(tar_bytes, workdir):
    """Configure and build the CGI SAPI from the pinned source. The few
    fixed configure options come from this file, never from the environment."""
    archive = workdir / 'php-5.4.1.tar.gz'
    archive.write_bytes(tar_bytes)
    with tarfile.open(archive) as tar:
        tar.extractall(workdir, filter='data')
    source = workdir / 'php-5.4.1'
    if not (source / 'sapi/cgi/cgi_main.c').is_file():
        raise RuntimeError('pinned source archive has no CGI SAPI')
    configure = ['./configure', '--without-pear', '--without-openssl',
                 '--without-pcre-regex', '--disable-all', '--enable-cgi']
    step = subprocess.run(configure, cwd=source, capture_output=True, text=True, timeout=1800)
    if step.returncode != 0:
        raise RuntimeError(f"configure failed: {step.stderr[-2000:]}")
    step = subprocess.run(['make', '-j2', 'sapi/cgi/php-cgi'], cwd=source,
                          capture_output=True, text=True, timeout=3600)
    if step.returncode != 0:
        raise RuntimeError(f"make failed: {step.stderr[-2000:]}")
    binary = source / 'sapi/cgi/php-cgi'
    if not binary.is_file() or binary.stat().st_size > MAX_BINARY_BYTES:
        raise RuntimeError('built php-cgi is missing or oversized')
    return binary.read_bytes()


def main():
    try:
        pins = json.loads((ROOT / 'tests/kvm/artifacts.json').read_text())[PIN_KEY]
    except KeyError:
        raise SystemExit(f"artifacts.json has no {PIN_KEY} pin")
    for field in ['url', 'sha256', 'source_sha256']:
        if field in pins and pins[field] == '':
            raise SystemExit(f"{field} pin is empty: a mutable reference is rejected")

    host = platform.system()
    machine = platform.machine()
    if (host, machine) != ('Linux', 'x86_64'):
        return record(ledger_outcome(
            f"build host is {host}/{machine}; the binary build runs on the "
            "disposable hosted-KVM runner path", 'X-PLATFORM'))
    if shutil.which('gcc') is None and shutil.which('clang') is None:
        return record(ledger_outcome('no C compiler toolchain', 'X-BUILD'))

    if len(pins['sha256']) != 64 or set(pins['sha256']) - set('0123456789abcdef'):
        raise SystemExit('source pin is not a sha256 digest')
    source_bytes = verified_download(pins, DEST / 'php-5.4.1.tar.gz')

    with tempfile.TemporaryDirectory(dir=DEST, prefix='php-cgi-build-') as directory:
        try:
            binary = build_from_source(source_bytes, Path(directory))
        except RuntimeError as failure:
            return record(ledger_outcome(str(failure)[:500], 'X-BUILD'))
        require_x86_64_elf(binary)
        (DEST / 'php-cgi').write_bytes(binary)
        (DEST / 'php-cgi').chmod(0o755)
        binary_path = DEST / 'php-cgi'
        binary_path.chmod(0o755)
        libraries = library_inventory(binary_path)
        return record('OBTAINED',
                      source_sha256=digest(source_bytes),
                      binary_sha256=digest(binary),
                      libraries={name: entry['sha256'] for name, entry in libraries.items()},
                      library_paths={name: entry['path'] for name, entry in libraries.items()})


if __name__ == '__main__':
    main()
