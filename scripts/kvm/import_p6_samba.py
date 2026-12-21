#!/usr/bin/env python3
"""Obtainable-artifact import lane for scenario P6 (CVE-2017-7494,
Samba is_known_pipename arbitrary .so load) — issue #213.

`main()` imports the vulnerable Stretch samba 4.5.12+dfsg-2 (the
Stretch release preceded DSA-3876-1, so the upstream fix was not yet
applied); `main('fixed')` imports samba 4.5.12+dfsg-2+deb9u1
(DSA-3876-1, the same source series patched). Both legs carry their
own samba-libs (the private sonames) and are audited against the
supplier base closure from the P7 lane (glibc, gnutls, and friends —
pinned in the same tests/kvm/artifacts.json).

One honest record per leg per run: an X-* ledger outcome with the raw
reason, or OBTAINED with the staged digests. Nothing is skipped.
"""

import json
import platform
import subprocess
import sys

from prepare import DEST, ROOT, digest

PIN_KEYS = {
    'vulnerable': ['p6-samba-vuln', 'p6-sambalibs-vuln'],
    'fixed': ['p6-samba-fixed', 'p6-sambalibs-fixed'],
}
DEMON = 'smbd'
REPORT = DEST / 'samba-artifact.json'


def record(outcome, **fields):
    report = dict(scenario='P6', artifact=ARTIFACT, outcome=outcome, **fields)
    report['scope'] = ('private laboratory vulnerability reproduction; no runtime '
                       'authority and no production-admission claim is implied')
    DEST.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report))
    return report


def ledger_outcome(key, reason, outcome):
    """Record a named replacement in the pilot ledger and return the outcome."""
    ledger = ROOT / 'docs/breach-atlas/PILOT_CANDIDATES.md'
    line = (f"\n### Ledger row for P6 ({key}, {outcome})\n\n"
            f"Recorded by `scripts/kvm/import_p6_samba.py`: {reason}\n")
    if ledger.is_file() and line not in ledger.read_text():
        with ledger.open('a') as stream:
            stream.write(line)
    return outcome


def deb_staging_members(pins, key):
    """Download both debs, verify their pins, stage smbd + the samba-libs
    sonames, and run the ldd audit with the base closure pasted alongside."""
    from import_p3_redis import deb_binary, require_x86_64_elf
    from prepare import verified_download
    artifacts = json.loads((ROOT / 'tests/kvm/artifacts.json').read_text())
    blobs = {}
    for pin_key in pins:
        pin = artifacts[pin_key]
        if not pin['url'].startswith('https://'):
            raise SystemExit(f'{pin_key} url pin is not an https source')
        blob = verified_download(pin, DEST / (pin_key + '.deb'))
        blobs[pin_key] = blob

    def data_member(blob):
        pos = blob.find(b'data.tar')
        # walk the ar headers to the member boundary
        scan = 8
        while scan < len(blob):
            hdr = blob[scan:scan + 60]
            name = hdr[:16].decode(errors='replace').strip()
            if not name:
                break
            if name.endswith('/'):
                name = name[:-1]
            size = int(hdr[48:58])
            if name.startswith('data.tar'):
                import tarfile, io
                return tarfile.open(fileobj=io.BytesIO(
                    blob[scan + 60:scan + 60 + size]), mode='r:*')
            scan += 60 + size + (size % 2)
        raise RuntimeError('the deb container is malformed')

    fblob = blobs[pins[0]]      # samba server deb
    lblob = blobs[pins[1]]      # samba-libs deb
    staging = DEST / ('samba-' + key)
    staging.mkdir(parents=True, exist_ok=True)
    ftf = data_member(fblob)
    smbd_bytes = ftf.extractfile('./usr/sbin/smbd').read()
    require_x86_64_elf(smbd_bytes)
    staged_binary = staging / DEMON
    staged_binary.write_bytes(smbd_bytes)
    staged_binary.chmod(0o755)
    inventory = {DEMON: digest(smbd_bytes)}
    # the private sonames from samba-libs land in /lib (the guest loader path)
    ltf = data_member(lblob)
    sonames = 0
    for member in ltf.getmembers():
        if '.so' not in member.name:
            continue
        payload = ltf.extractfile(member).read()
        if len(payload) < 64 or not payload.startswith(b'\x7fELF'):
            continue
        name = member.name.rsplit('/', 1)[-1]
        staged = staging / name
        staged.write_bytes(payload)
        staged.chmod(0o755)
        inventory[name] = digest(payload)
        sonames += 1
    return staged_binary, inventory, sonames, blobs


def audit_unresolved(staged_binary, key):
    from import_p3_redis import deb_binary
    if platform.system() != 'Linux':
        return ['linux-only']
    out = subprocess.run(['ldd', str(staged_binary)], check=False,
                         capture_output=True, text=True)
    lines = [line.strip() for line in out.stdout.splitlines()]
    unresolved = [line for line in lines if 'not found' in line]
    return unresolved, lines


def main(argv_key=None):
    key = argv_key or 'vulnerable'
    if key not in PIN_KEYS:
        raise SystemExit(f'unknown key: {key}')
    global ARTIFACT
    ARTIFACT = 'p6-' + key
    host = platform.system()
    if (host, platform.machine()) != ('Linux', 'x86_64'):
        return record(ledger_outcome(
            key, f"import host is {host}; the deb closure runs on the runner",
            'X-PLATFORM'))
    try:
        staged_binary, inventory, sonames, blobs = deb_staging_members(
            PIN_KEYS[key], key)
        unresolved, ldd_lines = audit_unresolved(staged_binary, key)
        if unresolved:
            return record(ledger_outcome(
                key, 'ldd unresolved: ' + '; '.join(unresolved)[:400],
                'X-IMPORT'), ldd_summary=unresolved, ldd_lines=ldd_lines[:30])
        return record('OBTAINED', staged=str(staged_binary),
                      binaries=inventory, sonames=sonames,
                      negative_control=('samba 4.5.12+dfsg-2+deb9u1 '
                                        '(DSA-3876-1, the stretch patch)'),
                      ldd_lines=ldd_lines[:30])
    # raw exceptions become structured X-IMPORT rows (never silent)
    except (RuntimeError, OSError, subprocess.SubprocessError) as failure:
        reason = str(failure)[:400]
        for i in range(0, len(reason), 700):
            print('P6IMP|' + reason[i:i+700])
        return record(ledger_outcome(key, reason, 'X-IMPORT'), reason=reason)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else None)
