#!/usr/bin/env python3
"""Obtainable-artifact build lane for scenario P4 (Heartbleed,
CVE-2014-0160 TLS heartbeat read overrun) — issue #213.

`main()` builds the vulnerable OpenSSL 1.0.1c (the 2012-05-10 release;
the heartbeat read overrun of CVE-2014-0160 is present unpatched).
`main('openssl-1.0.1g')` builds the fixed negative control (1.0.1g is
the release carrying the complete fix; 1.0.1f is refused as a control —
the vulnerable range is 1.0.1 through 1.0.1f). Both build from pinned
www.openssl.org sources in an essentially static configuration
(`no-shared no-zlib`), so each guest leg packs a self-contained ELF
with no distro library closure; any shared-only dependency fails the
linker instead of leaking silently (an honest X-BUILD).

The staged artifact is the openssl CLI, which serves both as the guest
TLS daemon (`s_server`) and as the certificate/key generator used by
the runner lane at image-build time.

The lane's two honest outcomes per artifact mirror build_p2_httpd: a
pinned validated ELF with digests, or a structured X-* ledger outcome
that replaces the scenario per the benchmark ledger rules. Nothing is
ever skipped.
"""

import json
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from prepare import DEST, ROOT, digest

PIN_KEYS = {'openssl-1.0.1c': 'openssl-1.0.1c',
            'openssl-1.0.1g': 'openssl-1.0.1g'}
DEFAULT_PIN = 'openssl-1.0.1c'
REPORT = DEST / 'openssl-artifact.json'

MAX_SOURCE_BYTES = 64 * 1024 * 1024
MAX_BINARY_BYTES = 16 * 1024 * 1024
BUILD_TIMEOUT_SECONDS = 60 * 60

BUILD_PREFIX = 'openssl-artifacts'


def record(outcome, **fields):
    report = dict(scenario='P4', artifact=ARTIFACT, outcome=outcome, **fields)
    report['scope'] = ('private laboratory vulnerability reproduction; no runtime '
                       'authority and no production-admission claim is implied')
    DEST.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))
    return report


def ledger_outcome(key, reason, outcome):
    """Record a named replacement in the pilot ledger and return the outcome."""
    ledger = ROOT / 'docs/breach-atlas/PILOT_CANDIDATES.md'
    line = (f"\n### Ledger row for P4 ({key}, {outcome})\n\n"
            f"Recorded by `scripts/kvm/build_p4_openssl.py`: {reason}\n")
    if ledger.is_file() and line not in ledger.read_text():
        with ledger.open('a') as stream:
            stream.write(line)
    return outcome


def run_step(argv, cwd):
    """Run one build step with bounded diagnostics."""
    step = subprocess.run(argv, cwd=cwd, check=False,
                          capture_output=True, timeout=BUILD_TIMEOUT_SECONDS)
    if step.returncode != 0:
        raise RuntimeError('%s failed rc=%d stderr=%r' % (
            argv[0], step.returncode, step.stderr[-3500:]))




def compile_stage_client(libs_dir):
    """Build the static scenario client and stage it beside the daemon."""
    source = Path(__file__).resolve().parent / 'p4client.c'
    out = DEST / 'p4-client'
    proce = subprocess.run(['cc', '-static', '-O2', '-o', str(out), str(source)],
                           check=False, capture_output=True, timeout=300)
    if proce.returncode != 0 or not out.is_file():
        raise RuntimeError('p4client compile failed rc=%d %r' % (
            proce.returncode, proce.stderr[-400:]))
    return out


def interp_path(elf):
    """PT_INTERP of an x86-64 ELF64, without loading it."""
    import struct
    assert elf[:4] == b'\x7fELF' and elf[5] == 1
    e_phoff, = struct.unpack_from('<Q', elf, 0x20)
    e_phentsize, e_phnum = struct.unpack_from('<HH', elf, 0x36)
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, = struct.unpack_from('<I', elf, off)
        if p_type != 3:
            continue
        p_offset, = struct.unpack_from('<Q', elf, off + 8)
        p_filesz, = struct.unpack_from('<Q', elf, off + 32)
        return elf[p_offset:p_offset + p_filesz].rstrip(b'\x00').decode()
    return None


def extract_pinned(session_dir, name, pin):
    """Download, digest-verify and extract the pinned source tree."""
    if not pin['url'].startswith('https://'):
        raise SystemExit(f'{name} url pin is not an https source')
    data_pin = dict(pin)
    from prepare import verified_download
    data = verified_download(data_pin, DEST / name)
    if len(data) > MAX_SOURCE_BYTES:
        raise RuntimeError(f'{name} exceeds the source size bound')
    import tarfile
    with tarfile.open(DEST / name, mode='r:*') as archive:
        roots = sorted(set(n.split('/')[0] for n in archive.getnames()))
        if len(roots) != 1:
            raise RuntimeError(f'{name} is not a single-root source tree: {roots}')
        archive.extractall(path=session_dir, filter='data')
    return session_dir / roots[0]


def main(argv_key=None):
    DEST.mkdir(parents=True, exist_ok=True)
    key = argv_key or DEFAULT_PIN
    global ARTIFACT
    ARTIFACT = key
    if key not in PIN_KEYS:
        raise SystemExit(f'unknown artifact key: {key}')
    pins = json.loads((ROOT / 'tests/kvm/artifacts.json').read_text())[key]

    host = platform.system()
    machine = platform.machine()
    if (host, machine) != ('Linux', 'x86_64'):
        return record(ledger_outcome(
            key, f"build host is {host}/{machine}; the binary build runs on the "
            "disposable hosted-KVM runner path", 'X-PLATFORM'))
    if shutil.which('gcc') is None and shutil.which('clang') is None:
        return record(ledger_outcome(key, 'no C compiler toolchain', 'X-BUILD'))
    if shutil.which('make') is None:
        return record(ledger_outcome(key, 'missing make build tooling', 'X-BUILD'))

    with tempfile.TemporaryDirectory(prefix=BUILD_PREFIX + '-') as session:
        session_dir = Path(session)
        try:
            source = extract_pinned(session_dir, key + '.tar.gz', pins)
            # no-shared: the guest packs one self-contained ELF per leg; the
            # linker fails on any shared-only dependency rather than leaking
            # a distro closure silently. no-zlib: heartbeat padding is not
            # mixed with compression state, so the leak reads plain process
            # memory and both legs stay byte-comparable.
            run_step([str(source / 'config'), 'no-shared', 'no-zlib',
                      '--prefix=' + str(session_dir / 'install'), '-fPIC',
                      '-Wno-error=implicit-function-declaration',
                      '-Wno-error=implicit-int',
                      '-Wno-error=deprecated-declarations',
                      '-Wno-stringop-overflow'], source)
            # The 1.0.1 series has no 'build_sw' target (run 50754943254);
            # the default target builds both engines and the CLI. -j1 is
            # mandatory: the 1.0.x Makefile races parallel `ar` updates of
            # libcrypto.a and the archive loses random members (runs
            # 50759844308/50767362535: undefined ERR_put_error /
            # OPENSSL_ia32cap at the final link).
            run_step(['make', '-j1'], source)
        except (RuntimeError, subprocess.SubprocessError) as failure:
            reason = str(failure)[:3500]
            # The CI log truncates single lines; split the reason so the
            # builder's evidence survives the writer.
            for i in range(0, len(reason), 700):
                print('P4BLD|' + reason[i:i+700])
            return record(ledger_outcome(key, reason, 'X-BUILD'), reason=reason)
        binary = source / 'apps' / 'openssl'
        if not binary.is_file():
            reason = 'built openssl binary missing from the source tree'
            return record(ledger_outcome(key, reason, 'X-BUILD'), reason=reason)
        staged = DEST / PIN_KEYS[key]
        staged.write_bytes(binary.read_bytes())
        staged.chmod(0o755)
        if staged.stat().st_size > MAX_BINARY_BYTES:
            reason = 'built openssl binary exceeds the size bound'
            return record(ledger_outcome(key, reason, 'X-BUILD'), reason=reason)
        from build_php_cgi import library_inventory
        from import_p3_redis import require_x86_64_elf
        require_x86_64_elf(staged.read_bytes())
        libs_dir = DEST / f'openssl-libs-{key}'
        if libs_dir.is_dir():
            shutil.rmtree(str(libs_dir))
        libs_dir.mkdir(parents=True, exist_ok=True)
        libraries = library_inventory(staged)
        # no-shared leaves the interpreter path out of ldd's soname list; the
        # guest arm invocation runs through the staged loader explicitly, so
        # the interpreter itself must join the staged closure (it is read from
        # the runner root -- the same glibc the build linked against).
        client = compile_stage_client(libs_dir)
        # 2. lane changes in issue_213.py (arm argv + manifest) — done there
        interp = interp_path(staged.read_bytes())
        if interp and interp not in libraries:
            loader = Path(interp)
            if not loader.is_file():
                raise RuntimeError(f'The ELF interpreter is absent on the runner: {interp}')
            loader_name = loader.name
            staged_loader = libs_dir / loader_name
            staged_loader.write_bytes(loader.read_bytes())
            staged_loader.chmod(0o755)
            libraries[loader_name] = dict(path=str(staged_loader),
                                          sha256=digest(staged_loader.read_bytes()))
        library_paths = {}
        for name, entry in libraries.items():
            staged_library = libs_dir / name
            staged_library.write_bytes(Path(entry['path']).read_bytes())
            staged_library.chmod(0o755)
            library_paths[name] = str(staged_library)
        return record('OBTAINED',
                      staged=str(staged),
                      client_sha256=digest(client.read_bytes()),
                      source_sha256=digest((DEST / (key + '.tar.gz')).read_bytes()),
                      binary_sha256=digest(staged.read_bytes()),
                      libraries={name: entry['sha256']
                                 for name, entry in libraries.items()},
                      library_paths=library_paths,
                      negative_control=('openssl-1.0.1g (CVE-2014-0160 fully '
                                        'fixed; 1.0.1-1.0.1f is the vulnerable '
                                        'range and 1.0.1f is refused as a '
                                        'control — same-source incomplete-fix '
                                        'train)'))


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else None)
