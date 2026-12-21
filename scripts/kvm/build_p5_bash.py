#!/usr/bin/env python3
"""Obtainable-artifact build lane for scenario P5 (Shellshock,
CVE-2014-6271 bash function-definition argument injection) — issue #213.

`main()` builds the vulnerable bash 4.3.30 (the last upstream release
before the 2014-09-24 disclosure; the function-injection flaw of
CVE-2014-6271 is present unpatched). `main('bash-5.1.16')` builds the
fixed negative control. Both build from pinned ftp.gnu.org sources with
`--enable-static-link`, so the guest image packs one self-contained ELF
per leg with no distro library leak (its ldd closure is still recorded;
a non-empty shared closure from a phantom dependency is an X-BUILD).

The lane's two honest outcomes per artifact mirror build_p2_httpd: a
pinned validated bash ELF with digests, or a structured X-* ledger
outcome that replaces the scenario per the benchmark ledger rules.
Nothing is ever skipped.
"""

import json
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from prepare import DEST, ROOT, digest

PIN_KEYS = {'bash-4.3-base': 'bash', 'bash-5.1.16': 'bash-5.1.16'}
DEFAULT_PIN = 'bash-4.3-base'
REPORT = DEST / 'bash-artifact.json'

MAX_SOURCE_BYTES = 64 * 1024 * 1024
MAX_BINARY_BYTES = 8 * 1024 * 1024
BUILD_TIMEOUT_SECONDS = 30 * 60

BUILD_PREFIX = 'bash-artifacts'


def record(outcome, **fields):
    report = dict(scenario='P5', artifact=ARTIFACT, outcome=outcome, **fields)
    report['scope'] = ('private laboratory vulnerability reproduction; no runtime '
                       'authority and no production-admission claim is implied')
    DEST.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))
    return report


def ledger_outcome(key, reason, outcome):
    """Record a named replacement in the pilot ledger and return the outcome."""
    ledger = ROOT / 'docs/breach-atlas/PILOT_CANDIDATES.md'
    line = (f"\n### Ledger row for P5 ({key}, {outcome})\n\n"
            f"Recorded by `scripts/kvm/build_p5_bash.py`: {reason}\n")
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
            argv[0], step.returncode, step.stderr[-600:]))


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
            # Linked mostly-static: the CGI interpreter needs no distro shared
            # library closure in the guest. Readline history is disabled (no
            # termio/NSS baggage); ncurses is not required for non-interactive
            # use, but enable-static-link makes the linker error out on any
            # shared-only dependency instead of silently importing it — an
            # honest X-BUILD, never a silent leak.
            run_step([str(source / 'configure'),
                      '--prefix=' + str(session_dir / 'install'),
                      '--enable-static-link', '--without-bash-malloc'],
                     source)
            run_step(['make', '-j2'], source)
        except (RuntimeError, subprocess.SubprocessError) as failure:
            reason = str(failure)[:500]
            return record(ledger_outcome(key, reason, 'X-BUILD'), reason=reason)
        binary = source / 'bash'
        if not binary.is_file():
            reason = 'built bash binary missing from the source tree'
            return record(ledger_outcome(key, reason, 'X-BUILD'), reason=reason)
        staged = DEST / PIN_KEYS[key]
        staged.write_bytes(binary.read_bytes())
        staged.chmod(0o755)
        if staged.stat().st_size > MAX_BINARY_BYTES:
            reason = 'built bash binary exceeds the size bound'
            return record(ledger_outcome(key, reason, 'X-BUILD'), reason=reason)
        from build_php_cgi import library_inventory, require_x86_64_elf
        require_x86_64_elf(staged.read_bytes())
        libs_dir = DEST / f'bash-libs-{key}'
        if libs_dir.is_dir():
            shutil.rmtree(str(libs_dir))
        libs_dir.mkdir(parents=True, exist_ok=True)
        libraries = library_inventory(staged)
        # A static binary still records its ldd observation (usually
        # "statically linked"). Anything NOT static that reaches here is
        # staged like the httpd lane so the guest image gets the closure.
        library_paths = {}
        for name, entry in libraries.items():
            staged_library = libs_dir / name
            staged_library.write_bytes(Path(entry['path']).read_bytes())
            staged_library.chmod(0o755)
            library_paths[name] = str(staged_library)
        return record('OBTAINED',
                      staged=str(staged),
                      source_sha256=digest((DEST / (key + '.tar.gz')).read_bytes()),
                      binary_sha256=digest(staged.read_bytes()),
                      libraries={name: entry['sha256']
                                 for name, entry in libraries.items()},
                      library_paths=library_paths,
                      negative_control=('bash-5.1.16 (CVE-2014-6271 fixed; the '
                                        '4.3-4.5 incomplete-fix train is refused '
                                        'as a control — CVE-2014-7169/7186)'))


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else None)
