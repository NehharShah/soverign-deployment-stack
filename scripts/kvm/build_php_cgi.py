#!/usr/bin/env python3
"""Obtainable-artifact probe and build lane for scenario P1 (php-cgi 5.4.1,
CGI SAPI) — issue #208/#209, lane L2.

`main()` builds the vulnerable 5.4.1 interpreter; `main('php-cgi-5.4.2')`
builds the patched negative control (the release that fixed CVE-2012-1823).
Both run from pinned museum.php.net sources. The probe has exactly two honest
outcomes per artifact: a pinned, validated php-cgi binary with its
shared-library inventory and digests recorded (the ldd-digest discipline of
issue #12), or a structured ledger outcome — `X-PLATFORM` when the host
cannot build it, `X-BUILD` when the build itself fails — which replaces the
scenario per the benchmark ledger rules. Nothing is ever skipped.

Python only orchestrates; the recipe and inventory validation stay in Rust
(`crates/guest-image`). On macOS this records `X-PLATFORM`; the Linux build
lane runs on the disposable hosted-KVM runner path.
"""

import json
import platform
import struct
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

from prepare import DEST, ROOT, digest, verified_download

# artifact key -> staged binary name under .local/kvm (issue-208 consumers
# read the 5.4.1 report and staged binary; issue-209 also builds the control).
PIN_KEYS = {'php-cgi-5.4.1': 'php-cgi', 'php-cgi-5.4.2': 'php-cgi-5.4.2'}
DEFAULT_PIN = 'php-cgi-5.4.1'
REPORT = DEST / 'php-cgi-artifact.json'

# Sized after the observed php-5.4.1 configure/make footprint (a few hundred MiB).
MAX_SOURCE_BYTES = 128 * 1024 * 1024
MAX_BINARY_BYTES = 64 * 1024 * 1024

ARTIFACT = DEFAULT_PIN
ARG = PIN_KEYS[DEFAULT_PIN]


def record(outcome, **fields):
    report = dict(scenario='P1', artifact=ARTIFACT, outcome=outcome, **fields)
    report['scope'] = ('private laboratory vulnerability reproduction; no runtime '
                       'authority and no production-admission claim is implied')
    DEST.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))
    return report


def ledger_outcome(reason, outcome):
    """Record a named replacement in the pilot ledger and return the outcome."""
    ledger = ROOT / 'docs/breach-atlas/PILOT_CANDIDATES.md'
    line = (f"\n### Ledger row for P1 ({ARTIFACT}, {outcome})\n\n"
            f"Recorded by `scripts/kvm/build_php_cgi.py`: {reason}\n")
    if ledger.is_file() and line not in ledger.read_text():
        with ledger.open('a') as handle:
            handle.write(line)
    return outcome


def require_x86_64_elf(binary):
    """Same structural check as prepare_rce.py, minus the static-only rule."""
    if len(binary) < 64 or binary[:4] != b'\x7fELF' or binary[4] != 2 or binary[5] != 1:
        raise RuntimeError('php-cgi is not a little-endian 64-bit ELF')
    if int.from_bytes(binary[18:20], 'little') != 0x3E:
        raise RuntimeError('php-cgi is not x86-64')


def elf_interpreter(binary_path):
    """The PT_INTERP path of a dynamically linked ELF, parsed from the program
    headers (ldd does not list the loader itself). None for a static binary."""
    data = Path(binary_path).read_bytes()
    if data[:4] != b'\x7fELF':
        return None
    e_phoff = struct.unpack_from('<Q', data, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from('<HH', data, 0x36)
    for index in range(e_phnum):
        offset = e_phoff + index * e_phentsize
        try:
            if struct.unpack_from('<I', data, offset)[0] != 3:  # PT_INTERP
                continue
            start = struct.unpack_from('<Q', data, offset + 8)[0]
            size = struct.unpack_from('<Q', data, offset + 32)[0]
            return data[start:start + size].split(b'\0', 1)[0].decode()
        except (struct.error, UnicodeDecodeError):
            return None
    return None


def library_inventory(binary_path):
    """The ldd-digest discipline of issue #12: every resolved shared library is
    recorded with its digest and resolved path, or the inventory is empty for a
    static binary."""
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
    # The ELF interpreter (PT_INTERP) is NOT an ldd '=>' line; a dynamic
    # binary whose loader is absent cannot exec at all (the issue-209
    # hardware 502s: every ldd inventory omitted /lib64/ld-linux-...). The
    # loader is therefore inventoried like any other library.
    loader = elf_interp(binary_path)
    if loader is not None:
        loader_path = Path(loader)
        if loader_path.is_file():
            libraries[loader_path.name] = {
                'sha256': digest(loader_path.read_bytes()),
                'path': loader,
            }
    return dict(sorted(libraries.items()))


def elf_interp(binary_path):
    """Read the PT_INTERP path out of an ELF64 little-endian binary
    directly (no readelf dependency): program headers from e_phoff,
    entry type 3, the path in p_offset..p_filesz."""
    import struct
    data = binary_path.read_bytes()
    if data[:5] != b'\x7fELF\x02' or data[5:6] != b'\x01':
        return None
    phoff = struct.unpack_from('<Q', data, 0x20)[0]
    phentsize = struct.unpack_from('<H', data, 0x36)[0]
    phnum = struct.unpack_from('<H', data, 0x38)[0]
    for index in range(phnum):
        base = phoff + index * phentsize
        p_type = struct.unpack_from('<I', data, base)[0]
        p_offset = struct.unpack_from('<Q', data, base + 8)[0]
        p_filesz = struct.unpack_from('<Q', data, base + 32)[0]
        if p_type == 3:
            return data[p_offset:p_offset + p_filesz].rstrip(b'\x00').decode('ascii')
    return None


def build_from_source(tar_bytes, workdir, version):
    """Configure and build the CGI SAPI from the pinned source. The few fixed
    configure options come from this file, never from the environment."""
    archive = workdir / (version + '.tar.gz')
    archive.write_bytes(tar_bytes)
    with tarfile.open(archive) as tar:
        tar.extractall(workdir, filter='data')
    source = workdir / version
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


def main(key=DEFAULT_PIN):
    global ARTIFACT, ARG
    ARTIFACT, ARG = key, PIN_KEYS[key]
    try:
        pins = json.loads((ROOT / 'tests/kvm/artifacts.json').read_text())[key]
    except KeyError:
        raise SystemExit(f"artifacts.json has no {key} pin")
    # A pin must be a real digest and an https source: a mutable reference or a
    # downgrade URL is refused here, not lazily validated downstream.
    pins['url'] = pins.get('url', '')
    pins['sha256'] = pins.get('sha256', '')
    if not pins['url'].startswith('https://'):
        raise SystemExit('url pin is not an https source: a mutable or cleared reference is rejected')
    if len(pins['sha256']) != 64 or set(pins['sha256']) - set('0123456789abcdef'):
        raise SystemExit('source pin is not a sha256 digest')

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
    source_bytes = verified_download(pins, DEST / (ARG + '.tar.gz'))

    with tempfile.TemporaryDirectory(dir=DEST, prefix=ARG + '-build-') as directory:
        try:
            version = pins.get('version', 'php-5.4.1').split('-')[0]
            binary = build_from_source(source_bytes, Path(directory),
                                       'php-' + version.lstrip('php'))
        except RuntimeError as failure:
            return record(ledger_outcome(str(failure)[:500], 'X-BUILD'))
        require_x86_64_elf(binary)
        (DEST / ARG).write_bytes(binary)
        (DEST / ARG).chmod(0o755)
        binary_path = DEST / ARG
        binary_path.chmod(0o755)
        libraries = library_inventory(binary_path)
        # The ELF interpreter is not in the ldd listing but execve requires it;
        # without it the guest cannot start the binary at all.
        interp = elf_interpreter(binary_path)
        if interp is not None:
            if not Path(interp).is_file():
                return record(ledger_outcome(
                    f"ELF interpreter {interp} is missing on the build host",
                    'X-BUILD'))
            libraries[Path(interp).name] = {
                'sha256': digest(Path(interp).read_bytes()),
                'path': interp,
            }
            libraries = dict(sorted(libraries.items()))
        return record('OBTAINED',
                      staged=str(binary_path),
                      source_sha256=digest(source_bytes),
                      binary_sha256=digest(binary),
                      libraries={name: entry['sha256'] for name, entry in libraries.items()},
                      library_paths={name: entry['path'] for name, entry in libraries.items()})


if __name__ == '__main__':
    main()
