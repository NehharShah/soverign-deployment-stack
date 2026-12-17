#!/usr/bin/env python3
"""Binary-import lane for scenario P3 (Debian redis Lua sandbox escape,
CVE-2022-0543 / Debian bug #1005787) — issue #212, lane L2.

`main()` imports the vulnerable Debian redis-server 5.0.7-2 trio (server deb,
tools deb, liblua5.1); `main('fixed')` imports the DSA-5081-1 negative control
(5.0.14-1+deb10u2, which keeps the same external liblua5.1 linkage and the
same eval authority, so the control exercises exactly the packaging fix).
Extracting from the debs — the daemon is the redis-check-rdb multioctl ELF
referenced by the redis-server deb's /usr/bin/redis-server symlink — and
validating the inventory is the ldd-digest discipline of issue #12
(PILOT_CANDIDATES.md P3 row). The staging format matches the php lane:
validated ELFs plus a JSON report, or a structured ledger outcome. On the
local checkout the ELF validation is structural only; the loader-level
inventory (ldd) runs on the Linux hosted-KVM path where the guest image is
packed (issue #012 pattern).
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

PIN_KEYS = {'vulnerable': 'redis-server-5.0.7-2', 'fixed': 'redis-server-5.0.14-1+deb10u2'}
TOOLS_KEYS = {'vulnerable': 'redis-tools-5.0.7-2', 'fixed': 'redis-tools-5.0.14-1+deb10u2'}
LIBLUA_PIN = 'liblua5.1-0'
# The glibc 2.29-2 deb carries the daemons' ENTIRE loader closure (glibc 2.29
# still packs libcrypt/libpthread/libdl/librt inside libc6); without it the
# imported ELFs die status 1 in the minimal guest (issue #212 resumption
# finding). See LIBC_MEMBERS below for why 2.29 and not buster's 2.28. Both
# P3 legs use the same libc digest.
LIBC6_PIN = 'libc6-2.29-2'
# The daemons' full runtime closure beyond glibc — redis-tools 5.0.7-2
# Depends lines are the record: libatomic1, libhiredis0.14, libjemalloc2
# (itself pulling libgcc1/libstdc++6), liblua5.1 plus Debian's lua-bitop /
# lua-cjson. (member path in the deb, staged soname under lib/)
EXTRA_PINS = (
    ('libatomic1-8.3.0-6', 'usr/lib/x86_64-linux-gnu/libatomic.so.1.2.0',
     'libatomic.so.1'),
    ('libgcc1-8.3.0-6', 'lib/x86_64-linux-gnu/libgcc_s.so.1', 'libgcc_s.so.1'),
    ('libstdc++6-8.3.0-6', 'usr/lib/x86_64-linux-gnu/libstdc++.so.6.0.25',
     'libstdc++.so.6'),
    ('libhiredis0.14-0.14.0-3', 'usr/lib/x86_64-linux-gnu/libhiredis.so.0.14',
     'libhiredis.so.0.14'),
    ('libjemalloc2-5.1.0-3', 'usr/lib/x86_64-linux-gnu/libjemalloc.so.2',
     'libjemalloc.so.2'),
    ('lua-bitop-1.0.2-5', 'usr/lib/x86_64-linux-gnu/liblua5.1-bitop.so.0.0.0',
     'liblua5.1-bitop.so.0'),
    ('lua-cjson-2.1.0+dfsg-2.1',
     'usr/lib/x86_64-linux-gnu/liblua5.1-cjson.so.0.0.0', 'liblua5.1-cjson.so.0'),
)
# Members WITHIN the pinned libc6 deb (its soname entries are symlinks; stage
# the real versioned -2.29.so files under the soname names the guest expects
# relative to the staged lib/ directory). The closure is glibc 2.29, not
# buster's 2.28: the pinned redis-tools 5.0.7-2 multioctl ELF requires the
# GLIBC_2.29-versioned libm `log` symbol (verified in its .gnu.version_r and
# observed as the in-guest loader error 'libm.so.6: version GLIBC_2.29 not
# found'); glibc 2.29 serves both legs (the DSA control needs only <=2.28).
LIBC_MEMBERS = (
    ('lib/x86_64-linux-gnu/ld-2.29.so', 'ld-linux-x86-64.so.2'),
    ('lib/x86_64-linux-gnu/libc-2.29.so', 'libc.so.6'),
    ('lib/x86_64-linux-gnu/libm-2.29.so', 'libm.so.6'),
    ('lib/x86_64-linux-gnu/libpthread-2.29.so', 'libpthread.so.0'),
    ('lib/x86_64-linux-gnu/libdl-2.29.so', 'libdl.so.2'),
    ('lib/x86_64-linux-gnu/libcrypt-2.29.so', 'libcrypt.so.1'),
    ('lib/x86_64-linux-gnu/librt-2.29.so', 'librt.so.1'),
)
REPORT = DEST / 'redis-artifact.json'

MAX_DEB_BYTES = 8 * 1024 * 1024
MAX_BINARY_BYTES = 16 * 1024 * 1024


def record(outcome, **fields):
    report = dict(scenario='P3', artifact=ARTIFACT, outcome=outcome, **fields)
    report['scope'] = ('private laboratory vulnerability reproduction; no runtime '
                       'authority and no production-admission claim is implied')
    DEST.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))
    return report


def ledger_outcome(key, reason, outcome):
    ledger = ROOT / 'docs/breach-atlas/PILOT_CANDIDATES.md'
    line = (f"\n### Ledger row for P3 ({key}, {outcome})\n\n"
            f"Recorded by `scripts/kvm/import_p3_redis.py`: {reason}\n")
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
    """Extract one executable member from a .deb data.tar (xz or zstd-free)."""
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
    pins = [pins_map[key_a] for key_a in
            ((PIN_KEYS[key], TOOLS_KEYS[key], LIBLUA_PIN, LIBC6_PIN)
             + tuple(pin_key for pin_key, _, _ in EXTRA_PINS))]
    for pin in pins:
        if not pin['url'].startswith('https://'):
            raise SystemExit('url pin is not an https source: ' + pin['url'])
        if len(pin['sha256']) != 64 or set(pin['sha256']) - set('0123456789abcdef'):
            raise SystemExit('pin is not a sha256 digest: ' + pin['url'])

    server_deb, tools_deb, liblua_deb, libc6_deb = (
        verified_download(pin, DEST / pin['url'].rsplit('/', 1)[-1])
        for pin in pins[:4])
    libc_closing = {}
    for member_path, staged_name in LIBC_MEMBERS:
        blob = deb_binary(libc6_deb, member_path)
        require_x86_64_elf(blob)
        libc_closing[staged_name] = blob
    for pin_key, member_path, staged_name in EXTRA_PINS:
        extra_deb = verified_download(pins_map[pin_key],
                                      DEST / pins_map[pin_key]['url'].rsplit('/', 1)[-1])
        blob = deb_binary(extra_deb, member_path)
        require_x86_64_elf(blob)
        libc_closing[staged_name] = blob
    server_blob = deb_binary(tools_deb, 'usr/bin/redis-check-rdb')
    require_x86_64_elf(server_blob)
    liblua_blob = deb_binary(liblua_deb, 'usr/lib/x86_64-linux-gnu/liblua5.1.so.0.0.0')
    require_x86_64_elf(liblua_blob)
    if b'liblua5.1' not in server_blob:
        raise RuntimeError('the imported redis-server is NOT linked against the '
                           'external liblua5.1; the packaging fault is absent and '
                           'the P3 artifact is refused, never approximated')

    staged = 'redis-server' if key == 'vulnerable' else 'redis-server-fixed'
    (DEST / staged).write_bytes(server_blob)
    (DEST / staged).chmod(0o755)
    liblua_staged = DEST / 'liblua5.1.so.0'
    liblua_staged.write_bytes(liblua_blob)
    liblua_staged.chmod(0o755)

    inventory = {'redis-server': digest(server_blob),
                 'liblua5.1.so.0': digest(liblua_blob)}
    for staged_name, blob in libc_closing.items():
        library_staged = DEST / staged_name
        library_staged.write_bytes(blob)
        library_staged.chmod(0o755)
        inventory[staged_name] = digest(blob)
    if platform.system() == 'Linux':
        # The loader-level ldd-digest; the structural string check above stays
        # authoritative for the packaging fault, ldd only records the closure.
        list_out = subprocess.run(['ldd', str(DEST / staged)],
                                  check=False, capture_output=True, text=True)
        for line in list_out.stdout.splitlines():
            if 'liblua5.1.so.0' in line and '=>' in line:
                inventory['ldd_liblua_link'] = line.strip()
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
    report_note = ('negative control keeps the external liblua5.1 linkage and the '
                   'legitimate eval authority; only the packaging sandbox fix differs'
                   if key == 'fixed' else
                   'the daemon is the redis-check-rdb multioctl ELF; the redis-server '
                   'deb ships config plus the /usr/bin/redis-server symlink')
    return record('OBTAINED',
                  staged=str(DEST / ('redis-server' if key == 'vulnerable'
                                     else 'redis-server-fixed')),
                  note=report_note,
                  binaries=inventory,
                  negative_control='redis-server-5.0.14-1+deb10u2 (DSA-5081-1)')


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else None)
