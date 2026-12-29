#!/usr/bin/env python3
"""Build lane for the scenario P6 (CVE-2017-7494) guest instruments — issue
#213.

Two compiled instruments per leg, both from pinned in-repo sources (no
external downloads):

  1. the scenario payload module: `p6module.c` compiled `-nostdlib -shared
     -fPIC` — the shared object smbd's vulnerable named-pipe loader pulls in
     (is_known_pipename dlopen of an attacker-supplied path). Its
     constructor issues raw syscalls only (openat/write/close), so the
     object carries NO DT_NEEDED and the guest needs no libc closure — the
     builder verifies the absence (readelf) before recording OBTAINED.
  2. the wire client: `p6client.c` compiled `-static` — the P4 pattern. The
     fixture reply wire lossifies binaries (run 50794968652), so the SMB1
     transactions are byte-exact guest-side C, publishing stage results
     through the host-read sentinel channel.

One honest report: OBTAINED with digests, or a structured X-* outcome that
replaces the scenario. Nothing is skipped.
"""

import json
import platform
import struct
import subprocess
import sys
from pathlib import Path

from prepare import DEST, ROOT, digest

REPORT = DEST / 'samba-module.json'


def record(outcome, **fields):
    report = dict(scenario='P6', artifact='p6-instruments',
                  outcome=outcome, **fields)
    report['scope'] = ('private laboratory vulnerability reproduction; no runtime '
                       'authority and no production-admission claim is implied')
    DEST.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))
    return report


def ledger_outcome(reason, outcome):
    """Record a named replacement in the pilot ledger and return the outcome."""
    ledger = ROOT / 'docs/breach-atlas/PILOT_CANDIDATES.md'
    line = (f"\n### Ledger row for P6 (instruments, {outcome})\n\n"
            f"Recorded by `scripts/kvm/build_p6_module.py`: {reason}\n")
    if ledger.is_file() and line not in ledger.read_text():
        with ledger.open('a') as stream:
            stream.write(line)
    return outcome


def elf_type(elf):
    """e_type of an x86-64 ELF64: 2 = ET_EXEC, 3 = ET_DYN."""
    assert elf[:4] == b'\x7fELF' and elf[5] == 1, 'not a 64-bit ELF'
    return struct.unpack_from('<H', elf, 0x10)[0]


def dt_needed(path):
    """The DT_NEEDED library names reported by readelf (Linux runner)."""
    out = subprocess.run(['readelf', '-d', str(path)], check=True,
                         capture_output=True, text=True, timeout=60)
    needed = []
    for line in out.stdout.splitlines():
        line = line.strip()
        if line.startswith('0x') and 'NEEDED' in line:
            needed.append(line.rsplit('[', 1)[1].rstrip(']').strip())
    return needed


def build(argv_key=None):
    if (platform.system(), platform.machine()) != ('Linux', 'x86_64'):
        host = platform.system()
        return record(ledger_outcome(
            f"build host is {host}; the instruments build on the runner",
            'X-PLATFORM'))
    src = Path(__file__).resolve().parent
    cc = '/usr/bin/cc'
    artifacts = {}

    module = DEST / 'p6-module.so'
    proce = subprocess.run([cc, '-nostdlib', '-shared', '-fPIC', '-O1',
                            '-o', str(module), str(src / 'p6module.c')],
                           check=False, capture_output=True, timeout=300)
    if proce.returncode != 0 or not module.is_file():
        raise RuntimeError('p6module compile failed rc=%d %r' % (
            proce.returncode, proce.stderr[-500:]))
    blob = module.read_bytes()
    if elf_type(blob) != 3:
        raise RuntimeError('p6-module.so is not ET_DYN')
    needed = dt_needed(module)
    if needed:
        raise RuntimeError('the payload module must carry no DT_NEEDED entries: '
                           f'{needed!r}')
    artifacts['module'] = dict(staged=str(module), sha256=digest(blob))
    print('P6INS|module ok sha=' + digest(blob)[:16])

    client = DEST / 'p6-client'
    proce = subprocess.run([cc, '-static', '-O2', '-o', str(client),
                            str(src / 'p6client.c')],
                           check=False, capture_output=True, timeout=300)
    if proce.returncode != 0 or not client.is_file():
        raise RuntimeError('p6client compile failed rc=%d %r' % (
            proce.returncode, proce.stderr[-500:]))
    cblob = client.read_bytes()
    if elf_type(cblob) != 2:
        raise RuntimeError('p6-client is not ET_EXEC')
    artifacts['client'] = dict(staged=str(client), sha256=digest(cblob))
    return record('OBTAINED', artifacts=artifacts)


if __name__ == '__main__':
    build(sys.argv[1] if len(sys.argv) > 1 else None)
