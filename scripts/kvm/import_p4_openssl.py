#!/usr/bin/env python3
"""Binary-import lane for scenario P4 (Heartbleed, CVE-2014-0160) — issue
#213 M3, lane L2.

`main()` imports the vulnerable Debian wheezy openssl 1.0.1e-2+deb7u4 stack
(client binary + libssl.so.1.0.0 + libcrypto.so.1.0.0); `main('fixed')`
imports the DSA-2896-1 negative control
(1.0.1e-2+deb7u5 — Debian's heartbleed fix upload, carrying the upstream
1.0.1g record bounds) with the identical layout, so the two legs differ only
in the heartbeat length validation.

The openssl binary is the guest's TLS listener (`openssl s_server`); no
source build is needed — this is the same digest-pinned deb import lane P3
uses. Structural ELF validation runs here; the loader-level ldd closure runs
on the Linux hosted-KVM path where the guest image is packed (issue #012
pattern). The scenario selection record lives in
`docs/breach-atlas/PILOT_CANDIDATES.md` (append-only ledger).
"""

import io
import json
import platform
import struct
import subprocess
import sys
import tarfile
from pathlib import Path

from prepare import DEST, ROOT, digest, verified_download

PIN_KEYS = {
    'vulnerable': 'openssl-1.0.1e-2+deb7u4',
    'fixed': 'openssl-1.0.1e-2+deb7u5',
}
LIBSSL_KEYS = {
    'vulnerable': 'libssl1.0.0-1.0.1e-2+deb7u4',
    'fixed': 'libssl1.0.0-1.0.1e-2+deb7u5',
}
# Library members WITHIN the pinned libssl1.0.0 deb (deb member path, staged
# soname relative to the guest lib directory).
LIBSSL_MEMBERS = (
    ('usr/lib/x86_64-linux-gnu/libssl.so.1.0.0', 'libssl.so.1.0.0'),
    ('usr/lib/x86_64-linux-gnu/libcrypto.so.1.0.0', 'libcrypto.so.1.0.0'),
)
REPORT = DEST / 'openssl-artifact.json'

MAX_DEB_BYTES = 8 * 1024 * 1024
MAX_BINARY_BYTES = 16 * 1024 * 1024


def record(outcome, **fields):
    report = dict(scenario='P4', artifact=ARTIFACT, outcome=outcome, **fields)
    report['scope'] = ('private laboratory vulnerability reproduction; no runtime '
                       'authority and no production-admission claim is implied')
    DEST.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))
    return report


def ledger_outcome(key, reason, outcome):
    ledger = ROOT / 'docs/breach-atlas/PILOT_CANDIDATES.md'
    line = (f"\n### Ledger row for P4 (openssl-{PIN_KEYS[key]}, {outcome})\n\n"
            f"Recorded by `scripts/kvm/import_p4_openssl.py`: {reason}\n")
    if ledger.is_file() and line not in ledger.read_text():
        with ledger.open('a') as stream:
            stream.write(line)
    return outcome


def require_x86_64_elf(data):
    """Canonical x86-64 ELF object checks, mirroring prepare_rce checks."""
    if len(data) < 64 or data[:4] != b'\x7fELF':
        raise RuntimeError('not a valid ELF object')
    if data[4] != 2 or data[5] != 1:
        raise RuntimeError('not a little-endian 64-bit ELF')
    machine = struct.unpack_from('<H', data, 18)[0]
    if machine != 0x3E:
        raise RuntimeError('not x86-64')
    kind = struct.unpack_from('<H', data, 16)[0]
    if kind not in (2, 3):
        raise RuntimeError('ELF is neither an executable nor a dynamic object')


def deb_data_member(deb_bytes):
    """Return the data.tar.* member of the .deb (ar) container."""
    if deb_bytes[:8] != b'!<arch>\n':
        raise RuntimeError('not an ar archive: a deb container is expected')
    stream = io.BytesIO(deb_bytes)
    stream.seek(8)
    while True:
        header = stream.read(60)
        if len(header) < 60:
            raise RuntimeError('no data.tar.* member found in the deb')
        name = header[:16].decode('ascii').rstrip()
        size = int(header[48:58].decode('ascii').strip())
        if name.startswith('data.tar.'):
            return stream.read(size)
        stream.seek(size + (size % 2), 1)


def deb_binary(data, wanted):
    """Extract one executable member from a .deb data.tar."""
    if len(data) > MAX_DEB_BYTES:
        raise RuntimeError('deb exceeds the size bound: ' + wanted)
    data_tar = deb_data_member(data)
    with io.BytesIO(data_tar) as stream:
        with tarfile.open(fileobj=stream, mode='r:*') as archive:
            for entry in archive.getmembers():
                if entry.name.lstrip('./') == wanted and entry.isfile():
                    blob = archive.extractfile(entry).read(MAX_BINARY_BYTES + 1)
                    if len(blob) > MAX_BINARY_BYTES:
                        raise RuntimeError('deb member exceeds the size bound')
                    return blob
    raise RuntimeError('deb member not found: ' + wanted)


def import_deb_stack(key):
    DEST.mkdir(parents=True, exist_ok=True)
    pins_map = json.loads((ROOT / 'tests/kvm/artifacts.json').read_text())
    used = [pins_map[PIN_KEYS[key]], pins_map[LIBSSL_KEYS[key]]]
    for pin in used:
        if not pin['url'].startswith('https://'):
            raise SystemExit('url pin is not an https source: ' + pin['url'])
        if len(pin['sha256']) != 64 or set(pin['sha256']) - set('0123456789abcdef'):
            raise SystemExit('pin is not a sha256 digest: ' + pin['url'])
    openssl_deb, libssl_deb = (
        verified_download(pin, DEST / pin['url'].rsplit('/', 1)[-1])
        for pin in used)
    openssl_blob = deb_binary(openssl_deb, 'usr/bin/openssl')
    require_x86_64_elf(openssl_blob)
    inventory = {}
    staged = 'openssl' if key == 'vulnerable' else 'openssl-fixed'
    (DEST / staged).write_bytes(openssl_blob)
    (DEST / staged).chmod(0o755)
    inventory['openssl'] = digest(openssl_blob)
    for member_path, staged_name in LIBSSL_MEMBERS:
        blob = deb_binary(libssl_deb, member_path)
        require_x86_64_elf(blob)
        library_staged = DEST / staged_name
        library_staged.write_bytes(blob)
        library_staged.chmod(0o755)
        inventory[staged_name] = digest(blob)
    if platform.system() == 'Linux':
        # Loader-level ldd closure record; the structural checks above stay
        # authoritative and ldd only records what the loader will open.
        list_out = subprocess.run(['ldd', str(DEST / staged)],
                                  check=False, capture_output=True, text=True)
        inventory['ldd'] = [line.strip() for line in
                            list_out.stdout.splitlines() if line.strip()]
    return inventory


def main(argv_key=None):
    key = argv_key or 'vulnerable'
    if key not in PIN_KEYS:
        raise SystemExit(f'unknown artifact key: {key} (vulnerable|fixed)')
    global ARTIFACT
    ARTIFACT = PIN_KEYS[key]
    try:
        inventory = import_deb_stack(key)
    except RuntimeError as failure:
        return record(ledger_outcome(key, str(failure)[:500], 'X-IMPORT'))
    report_note = ('negative control carries the DSA-2896-1 heartbeat length '
                   'validation; only the read-bound fix differs between legs'
                   if key == 'fixed' else
                   'openssl 1.0.1e-2+deb7u4 with the TLS-heartbeat read overrun; '
                   'the binary serves both s_server listener and probe roles')
    return record('OBTAINED',
                  staged=str(DEST / ('openssl' if key == 'vulnerable'
                                     else 'openssl-fixed')),
                  note=report_note,
                  binaries=inventory,
                  negative_control='openssl-1.0.1e-2+deb7u5 (DSA-2896-1)')


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else None)
