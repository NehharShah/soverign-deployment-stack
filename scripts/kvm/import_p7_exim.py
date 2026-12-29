#!/usr/bin/env python3
"""Binary-import lane for scenario P7 (Exim The Return of the WIZard,
CVE-2019-10149 pipe-command delivery) — issue #213, lane L2.

`main()` imports the vulnerable Debian exim4-daemon-light 4.89-2+deb9u3
daemon, `main('fixed')` the DSA-4469-1 control (4.89-2+deb9u7, the SAME
source pair — the strongest control form: only the security fix differs).
daemon-light deliberately rather than daemon-heavy: the light daemon's
closure is 13 sonames instead of 20+, and the CVE-2019-10149 recipient
parsing lives in the delivery path common to both (PILOT_CANDIDATES P7).

The runtime closure is pinned deb-by-deb from the Debian snapshot archive
into tests/kvm/artifacts.json `p7-*` keys and extracted by member path;
the libc closure is stretch glibc 2.24-11+deb9u3 (exactly the daemon's
build era — libnsl/libresolv included there, never approximated from the
buster 2.29-2 pin whose libc6 lacks libnsl.so.1). The lane checks the
daemon is x86-64 ELF and stages the whole set next to the P3 lane's
staging contract (.local/kvm), or records a structured X-IMPORT.
"""

import io
import json
import platform
import struct
import subprocess
import sys
import tarfile
from pathlib import Path

import time

from prepare import DEST, ROOT, digest, verified_download


def verified_download_retry(pin, destination, attempts=5):
    """Snapshot.debian.org intermittently 404s under datacenter-IP load; the
    same URL serves valid bytes from other vantage points, so the bounded
    retry with long backoff keeps the digest authority (the cached digest
    never changes: verified_download refuses wrong cached bytes first)."""
    last = None
    for attempt in range(attempts):
        try:
            if destination.exists():
                data = destination.read_bytes()
                if len(data) > 64 and __import__('hashlib').sha256(data).hexdigest() == pin['sha256']:
                    return data
            time.sleep(3)
            return verified_download(pin, destination)
        except (OSError, RuntimeError) as failure:
            last = failure
            print(f"retry {attempt + 1}/{attempts} for {pin['url'].rsplit('/', 1)[-1]}: {str(failure)[:120]}", flush=True)
            time.sleep([2, 8, 20, 40, 60][attempt])
    raise last

PIN_KEYS = {'vulnerable': 'p7-exim4-daemon-light-u3',
            'fixed': 'p7-exim4-daemon-light-u7'}
# deb pin -> (member path inside the deb, staged soname), plus the daemon's
# own member and member positions inside the libc6 deb.
LIB_MEMBERS = (
    ('libgnutls30', 'usr/lib/x86_64-linux-gnu/libgnutls.so.30.13.1', 'libgnutls.so.30'),
    ('libp11-kit0', 'usr/lib/x86_64-linux-gnu/libp11-kit.so.0.2.0', 'libp11-kit.so.0'),
    ('libidn11', 'lib/x86_64-linux-gnu/libidn.so.11.6.16', 'libidn.so.11'),
    ('libtasn1-6', 'usr/lib/x86_64-linux-gnu/libtasn1.so.6.5.3', 'libtasn1.so.6'),
    ('libnettle6', 'usr/lib/x86_64-linux-gnu/libnettle.so.6.3', 'libnettle.so.6'),
    ('libhogweed4', 'usr/lib/x86_64-linux-gnu/libhogweed.so.4.3', 'libhogweed.so.4'),
    ('libgmp10', 'usr/lib/x86_64-linux-gnu/libgmp.so.10.3.2', 'libgmp.so.10'),
    ('libpcre3', 'lib/x86_64-linux-gnu/libpcre.so.3.13.3', 'libpcre.so.3'),
    ('libdb5.3', 'usr/lib/x86_64-linux-gnu/libdb-5.3.so', 'libdb-5.3.so'),
    ('zlib1g', 'lib/x86_64-linux-gnu/libz.so.1.2.8', 'libz.so.1'),
    ('libffi6', 'usr/lib/x86_64-linux-gnu/libffi.so.6.0.4', 'libffi.so.6'),
)
LIBC6_PIN = 'p7-libc6'
# The stretch-era glibc 2.24 closure: every soname the light daemon's
# loader resolves, from the same clan the daemon was built with (the P3
# 2.29-2 pin intentionally does NOT carry libnsl.so.1).
LIBC_MEMBERS = (
    ('lib/x86_64-linux-gnu/ld-2.24.so', 'ld-linux-x86-64.so.2'),
    ('lib/x86_64-linux-gnu/libc-2.24.so', 'libc.so.6'),
    ('lib/x86_64-linux-gnu/libm-2.24.so', 'libm.so.6'),
    ('lib/x86_64-linux-gnu/libpthread-2.24.so', 'libpthread.so.0'),
    ('lib/x86_64-linux-gnu/libdl-2.24.so', 'libdl.so.2'),
    ('lib/x86_64-linux-gnu/libcrypt-2.24.so', 'libcrypt.so.1'),
    ('lib/x86_64-linux-gnu/librt-2.24.so', 'librt.so.1'),
    ('lib/x86_64-linux-gnu/libnsl-2.24.so', 'libnsl.so.1'),
    ('lib/x86_64-linux-gnu/libresolv-2.24.so', 'libresolv.so.2'),
    # getpwnam("Debian-exim") resolves through glibc NSS: without modules the
    # daemon dies 'failed to find uid' (run 50627751543 console).
    ('lib/x86_64-linux-gnu/libnss_files-2.24.so', 'libnss_files.so.2'),
    ('lib/x86_64-linux-gnu/libnss_dns-2.24.so', 'libnss_dns.so.2'),
)
DAEMON_MEMBER = 'usr/sbin/exim4'
DAEMON_MAGNITUDE = b'Debian-exim'  # compiled-in EXIM_USER — the guest stages passwd for it

REPORT = DEST / 'exim-artifact.json'
MAX_DEB_BYTES = 8 * 1024 * 1024
MAX_BINARY_BYTES = 16 * 1024 * 1024


def record(outcome, **fields):
    report = dict(scenario='P7', artifact=ARTIFACT, outcome=outcome, **fields)
    report['scope'] = ('private laboratory vulnerability reproduction; no runtime '
                       'authority and no production-admission claim is implied')
    DEST.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))
    return report


def ledger_outcome(key, reason, outcome):
    ledger = ROOT / 'docs/breach-atlas/PILOT_CANDIDATES.md'
    line = (f"\n### Ledger row for P7 ({key}, {outcome})\n\n"
            f"Recorded by `scripts/kvm/import_p7_exim.py`: {reason}\n")
    if ledger.is_file() and line not in ledger.read_text():
        with ledger.open('a') as stream:
            stream.write(line)
    return outcome


def deb_data_member(deb_bytes):
    """Delegated to the P3 lane's ar/parsing helpers (same container)."""
    import import_p3_redis
    return import_p3_redis.deb_data_member(deb_bytes)


def deb_binary(data, wanted):
    import import_p3_redis
    return import_p3_redis.deb_binary(data, wanted)


INTERP_OLD_PREFIX = b'/lib64/ld-linux-x86-64.so.2'


def reinterp(loader_path=b'/lib/ld-linux-x86-64.so.2'):
    """ELF PT_INTERP relocation wrapper: returns a callable that rewrites the
    interpreter string of an x86-64 ELF in place. The guest root filesystem is
    read-only with a fixed inventory (no /lib64), so the Debian daemon cannot
    be exec'd directly and its own delivery re-exec (exim_path) fails with
    ENOENT (run 50720726435/50723748395, read from the wrapper's log channel).
    The replacement is shorter, so it fits the original segment with NUL
    padding and the file length is unchanged. The transformation is recorded
    in the import report with the before/after strings."""
    moved = loader_path + b'\x00' * (len(INTERP_OLD_PREFIX) + 1 - len(loader_path))
    assert len(moved) == len(INTERP_OLD_PREFIX) + 1

    def patch(blob):
        assert blob[:4] == b'\x7fELF' and blob[5] == 1, 'not a little-endian ELF'
        e_phoff, = struct.unpack_from('<Q', blob, 0x20)
        e_phentsize, e_phnum = struct.unpack_from('<HH', blob, 0x36)
        data = bytearray(blob)
        found = 0
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            p_type, = struct.unpack_from('<I', data, off)
            if p_type != 3:  # PT_INTERP
                continue
            p_offset, = struct.unpack_from('<Q', data, off + 8)
            p_filesz, = struct.unpack_from('<Q', data, off + 32)
            current = bytes(data[p_offset:p_offset + p_filesz])
            if not current.startswith(INTERP_OLD_PREFIX + b'\x00'):
                raise RuntimeError('unexpected PT_INTERP content: ' + current[:40].hex())
            data[p_offset:p_offset + p_filesz] = moved + b'\x00' * (p_filesz - len(moved))
            found += 1
        if found != 1:
            raise RuntimeError(f'expected one PT_INTERP segment, found {found}')
        return bytes(data), {"from": INTERP_OLD_PREFIX.decode(),
                             "to": loader_path.decode()}
    return patch


def import_deb_stack(key):
    DEST.mkdir(parents=True, exist_ok=True)
    import import_p3_redis
    pins_map = json.loads((ROOT / 'tests/kvm/artifacts.json').read_text())
    needed = ([PIN_KEYS[key], LIBC6_PIN] + ['p7-' + p for p, _, _ in LIB_MEMBERS])
    for key_a in needed:
        pin = pins_map[key_a]
        if not pin['url'].startswith('https://'):
            raise RuntimeError('url pin is not an https source: ' + pin['url'])
        if len(pin['sha256']) != 64 or set(pin['sha256']) - set('0123456789abcdef'):
            raise RuntimeError('pin is not a sha256 digest: ' + pin['url'])

    daemon_deb = verified_download_retry(pins_map[PIN_KEYS[key]],
                                   DEST / f'exim-daemon-{key}.deb')
    daemon_blob = deb_binary(daemon_deb, DAEMON_MEMBER)
    if len(daemon_blob) > MAX_BINARY_BYTES:
        raise RuntimeError('the exim daemon exceeds the size bound')
    import_p3_redis.require_x86_64_elf(daemon_blob)
    if DAEMON_MAGNITUDE not in daemon_blob:
        raise RuntimeError('the imported daemon is not the Debian exim build '
                           '(compiled-in exim_user is absent): refused')
    daemon_blob, interp_note = reinterp()(daemon_blob)
    import_p3_redis.require_x86_64_elf(daemon_blob)
    inventory = {}
    staged_name = 'exim4' if key == 'vulnerable' else 'exim4-fixed'
    (DEST / staged_name).write_bytes(daemon_blob)
    (DEST / staged_name).chmod(0o755)
    inventory['exim4'] = digest(daemon_blob)
    # Recorded honestly: the PT_INTERP of the imported daemon was relocated
    # to the read-only guest path before staging; the staged digest above
    # therefore reflects the MODIFIED bytes. The pristine source-deb digest
    # is recorded separately under its own key (the deb passes verified_
    # download's pin digest check, so the two are the chain of custody).
    inventory['interp_relocation'] = interp_note
    inventory['source_deb_sha256'] = digest(daemon_deb)

    libc6_deb = verified_download_retry(pins_map[LIBC6_PIN],
                                  DEST / 'p7-libc6.deb')
    for member_path, staged_soname in LIBC_MEMBERS:
        blob = deb_binary(libc6_deb, member_path)
        import_p3_redis.require_x86_64_elf(blob)
        (DEST / staged_soname).write_bytes(blob)
        (DEST / staged_soname).chmod(0o755)
        inventory[staged_soname] = digest(blob)
    for pin_key, member_path, staged_soname in LIB_MEMBERS:
        deb = verified_download_retry(pins_map['p7-' + pin_key],
                                DEST / f'p7-{pin_key}.deb')
        blob = deb_binary(deb, member_path)
        import_p3_redis.require_x86_64_elf(blob)
        (DEST / staged_soname).write_bytes(blob)
        (DEST / staged_soname).chmod(0o755)
        inventory[staged_soname] = digest(blob)

    if platform.system() == 'Linux':
        list_out = subprocess.run(['ldd', str(DEST / staged_name)],
                                  check=False, capture_output=True, text=True)
        analysis = [line.strip() for line in list_out.stdout.splitlines()]
        unresolved = [line for line in analysis if 'not found' in line]
        inventory['ldd_summary'] = ('resolved' if not unresolved
                                    else 'unresolved: ' + '; '.join(unresolved)[:200])
        inventory['ldd_lines'] = analysis[:24]
    return inventory


def main(argv_key=None):
    key = argv_key or 'vulnerable'
    if key not in PIN_KEYS:
        raise SystemExit('unknown artifact key: ' + key)
    global ARTIFACT
    ARTIFACT = PIN_KEYS[key]
    try:
        inventory = import_deb_stack(key)
    except RuntimeError as failure:
        return record(ledger_outcome(key, str(failure)[:500], 'X-IMPORT'), reason=str(failure)[:500])
    note = ('the control is the SAME source pair with only the security fix '
            '(DSA-4469-1) applied; the light daemon carries the same '
            'recipient parsing the CVE lives in' if key == 'fixed'
            else 'the vulnerable stretch daemon; the light build keeps the '
                 'delivery path equality and shrinks the closure to 13 sonames')
    return record('OBTAINED',
                  staged=str(DEST / ('exim4' if key == 'vulnerable'
                                     else 'exim4-fixed')),
                  note=note,
                  binaries=inventory,
                  negative_control='p7-exim4-daemon-light-u7 (DSA-4469-1)')


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else None)
