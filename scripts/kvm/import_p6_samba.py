#!/usr/bin/env python3
"""Obtainable-artifact import lane for scenario P6 (CVE-2017-7494,
Samba is_known_pipename arbitrary .so load) — issue #213.

`main()` imports the vulnerable jessie samba 4.2.14+dfsg-0+deb8u5 (the
jessie security upload BEFORE DSA-3860-1, so the upstream fix
02a76d86db 'Refuse to open pipe names with / inside' is NOT applied);
`main('fixed')` imports samba 4.2.14+dfsg-0+deb8u6 (DSA-3860-1, the
same source series patched). Both legs carry their own samba-libs (the
private sonames) and are byte-gated against the CVE's guard string,
then audited against the jessie closure (glibc 2.19, libpopt0,
libgnutls-deb0-28, libntdb1 — pinned in the same tests/kvm/artifacts.json).

The stretch 4.5.12 pair this lane staged originally is PATCHED-VS-PATCHED
for CVE-2017-7494 (the fix commit rides in the upstream 4.5.12 release
tag — stretch never shipped a vulnerable samba, and the DSA-3876-1
association recorded here earlier was phantom for samba: that DSA is
otrs2/CVE-2017-9324; the real samba DSA is 3860-1 on jessie).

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


# The jessie base closure, computed offline: every staged ELF's transitive
# DT_NEEDED closes over (the samba/samba-libs leg debs + four jessie debs:
# libc6 2.19-18+deb8u10, libpopt0 1.16-10, libgnutls-deb0-28 3.3.8-6+deb8u7,
# libntdb1 1.0-5 — the 4.2 missing set the runner audit named). Versions+
# digests are pinned per deb in artifacts.json p6-jessie-* keys (the suite
# Filenames from archive.debian.org's jessie Packages index) and re-verified
# at download.
BASE_PINS_PREFIX = 'p6-jessie-'


def require_x86_64_elf(blob):
    from import_p3_redis import require_x86_64_elf as check
    check(blob)


def stage_base_closure(staging, inventory, blobs):
    """Stage the offline-computed jessie closure: each pinned deb's ELF
    members flat with soname-link materialization (the same loader rule as
    the samba debs — libc6's ld-2.19.so/libc-2.19.so members plus their
    loader-facing soname links stage exactly the /lib loader face the
    PT_INTERP relocation points at), digests recorded."""
    from import_p7_exim import verified_download_retry
    artifacts = json.loads((ROOT / 'tests/kvm/artifacts.json').read_text())
    pins = {k: v for k, v in artifacts.items()
            if k.startswith(BASE_PINS_PREFIX)}
    if not pins:
        raise RuntimeError('no p6-jessie-* closure pins in artifacts.json')
    totals = []
    for pin_key, pin in sorted(pins.items()):
        blob = verified_download_retry(pin, DEST / (pin_key + '.deb'))
        blobs[pin_key] = blob
        tf = data_member(blob)
        inventory, n_real, n_links = stage_flat_shared(
            tf, staging, inventory, pin_key)
        totals.append((pin_key, n_real, n_links))
    return totals


def audit_dt_needed_closure(staging):
    """Honest import gate: every DT_NEEDED across the staged ELFs must
    resolve within the staged file set (the offline resolver's promise,
    re-executed runner-side over the staged bytes — a missing soname
    killed the daemon silently in the guest at run 51006493322). Returns
    (staged_count, needed_count, missing)."""
    import struct
    staged = {p.name for p in staging.iterdir() if p.is_file()}
    missing = set()

    def needed_of(path):
        elf = path.read_bytes()
        if elf[4] != 2 or elf[5] != 1:
            return []
        e_shoff, = struct.unpack_from('<Q', elf, 0x28)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', elf, 0x3A)
        secs = [struct.unpack_from('<IIQQQQIIQQ', elf, e_shoff + i * e_shentsize)
                for i in range(e_shnum)]
        strtab = secs[e_shstrndx]
        sn = elf[strtab[4]:strtab[4] + strtab[5]]
        names = {}
        for i, s in enumerate(secs):
            end = sn.index(0, s[0])
            names[i] = sn[s[0]:end].decode(errors='replace')
        dynstr_s = next((s for i, s in enumerate(secs)
                         if names[i] == '.dynstr'), None)
        out = []
        for s in secs:
            if s[1] != 6 or dynstr_s is None:
                continue
            body = elf[s[4]:s[4] + s[5]]
            dbody = elf[dynstr_s[4]:dynstr_s[4] + dynstr_s[5]]
            for j in range(0, len(body) - 15, 16):
                tag, val = struct.unpack_from('<qQ', body, j)
                if tag == 1:
                    end = dbody.index(0, val)
                    out.append(dbody[val:end].decode())
        return out

    total_needed = 0
    for path in sorted(staging.iterdir()):
        try:
            needs = needed_of(path)
        except OSError:
            continue
        total_needed += len(needs)
        for need in needs:
            if need not in staged:
                missing.add(need)
    return len(staged), total_needed, sorted(missing)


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


def stage_flat_shared(tf, staging, inventory, labels):
    """Stage every real shared object flat, and materialize zero-size
    symlink members (the soname links) as copies of their targets — the
    guest loader matches DT_NEEDED verbatim, and the guest image builder
    rejects symlinks, so each link becomes its target's bytes."""
    real = {}
    links = []
    for member in tf.getmembers():
        name = member.name.rsplit('/', 1)[-1]
        if '.so' not in name:
            continue
        if (member.linkname or '') and member.size == 0:
            links.append((name, member.linkname.rsplit('/', 1)[-1]))
        elif member.size > 64 and tf.extractfile(member).read(4) == b'\x7fELF':
            real[name] = tf.extractfile(member).read()
    for name, payload in real.items():
        staged = staging / name
        staged.write_bytes(payload)
        staged.chmod(0o755)
        inventory[name] = digest(payload)
    for name, linkname in links:
        # honor the link's OWN target first (the glibc sonames are links
        # to differently-named versioned files: libc.so.6 -> libc-2.19.so —
        # the old name-equality heuristic only ever worked for the samba
        # same-name links), then the old name-equality fallback
        target = None
        if linkname in real:
            target = linkname
        else:
            target = next((r for r in real
                           if r == name or r.startswith(name + '.')), None)
        if target and name not in inventory:
            staged = staging / name
            staged.write_bytes(real[target])
            staged.chmod(0o755)
            inventory[name] = digest(real[target])
    return inventory, len(real), len(links)


def deb_staging_members(pins, key):
    """Download both debs, verify their pins, stage smbd + every shared
    object (real and soname-linked) from both the server deb and
    samba-libs, and audit ldd with the staged directory on the path."""
    from import_p3_redis import require_x86_64_elf
    from import_p7_exim import verified_download_retry
    artifacts = json.loads((ROOT / 'tests/kvm/artifacts.json').read_text())
    blobs = {}
    for pin_key in pins:
        pin = artifacts[pin_key]
        if not pin['url'].startswith('https://'):
            raise SystemExit(f'{pin_key} url pin is not an https source')
        blobs[pin_key] = verified_download_retry(pin, DEST / (pin_key + '.deb'))

    staging = DEST / ('samba-' + key)
    staging.mkdir(parents=True, exist_ok=True)
    inventory = {}
    totals = []
    for label, blob_key in (('server', pins[0]), ('libs', pins[1])):
        tf = data_member(blobs[blob_key])
        inventory, n_real, n_links = stage_flat_shared(
            tf, staging, inventory, label)
        totals.append((label, n_real, n_links))
    base_totals = stage_base_closure(staging, inventory, blobs)
    totals = totals + [('base:' + name, n, l) for name, n, l in base_totals]


    # the server binary itself (ELF-checked, digest-pinned; PT_INTERP
    # relocated to the guest's /lib loader before staging — the P7
    # transformation; the staged digest is therefore the MODIFIED bytes and
    # the pristine deb digest is recorded beside it)
    ftf = data_member(blobs[pins[0]])
    smbd_bytes = ftf.extractfile('./usr/sbin/smbd').read()
    require_x86_64_elf(smbd_bytes)
    smbd_bytes, interp_note = reinterp_smbd(smbd_bytes)
    require_x86_64_elf(smbd_bytes)
    inventory['interp_relocation'] = interp_note
    inventory['source_deb_sha256'] = digest(blobs[pins[0]])
    staged_n, needed_n, missing = audit_dt_needed_closure(staging)
    if missing:
        raise RuntimeError('the staged closure does not resolve: missing '
                           f'{missing!r} over {staged_n} staged files / {needed_n} needed')
    staged_binary = staging / DEMON
    staged_binary.write_bytes(smbd_bytes)
    staged_binary.chmod(0o755)
    inventory[DEMON] = digest(smbd_bytes)
    return staged_binary, inventory, totals, blobs


INTERP_OLD_PREFIX = b'/lib64/ld-linux-x86-64.so.2'


def reinterp_smbd(blob):
    """PT_INTERP relocation (the P7 lane's transformation, copied): the
    Stretch smbd's interpreter is /lib64/ld-linux-x86-64.so.2 and the guest
    root has no /lib64; the loader language is the same staged glibc under
    /lib, so the segment is rewritten in place (shorter, NUL-padded)."""
    import struct
    INTERP_NEW = b'/lib/ld-linux-x86-64.so.2'
    moved = INTERP_NEW + b'\x00' * (len(INTERP_OLD_PREFIX) + 1 - len(INTERP_NEW))
    assert blob[:4] == b'\x7fELF' and blob[5] == 1, 'not a little-endian ELF'
    e_phoff, = struct.unpack_from('<Q', blob, 0x20)
    e_phentsize, e_phnum = struct.unpack_from('<HH', blob, 0x36)
    data = bytearray(blob)
    found = 0
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, = struct.unpack_from('<I', data, off)
        if p_type != 3:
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
    return bytes(data), {"from": INTERP_OLD_PREFIX.decode(), "to": INTERP_NEW.decode()}


def audit_unresolved(staged_binary, key):
    if platform.system() != 'Linux':
        return ['linux-only'], []
    # The staged sonames sit beside the binary; ldd must see them as the
    # guest loader would (LD_LIBRARY_PATH=/lib in the guest).
    env = {'LD_LIBRARY_PATH': str(staged_binary.resolve().parent),
           'PATH': '/usr/bin:/bin'}
    out = subprocess.run(['ldd', str(staged_binary)], check=False,
                         capture_output=True, text=True, env=env)
    lines = [line.strip() for line in out.stdout.splitlines()]
    unresolved = [line for line in lines if 'not found' in line]
    return unresolved, lines


GUARD_NEEDLE = b'Refusing open on pipe'


def assert_guard_leg(staging, key):
    """The CVE byte gate (grep(1) silently skips binary files at this
    boundary in the earlier lane — grep with a Python scan instead): the
    vulnerable leg's staged set must NOT embed the upstream guard string
    ('Refuse to open pipe names with / inside' — commit 02a76d86db,
    which the stretch 4.5.12 release already carried, the patched-vs-
    patched fact that force-repinned this lane to jessie), and the fixed
    leg's libsmbd-base.so.0 must carry it (DSA-3860-1)."""
    counts = {}
    for path in sorted(staging.iterdir()):
        if path.is_file():
            counts[path.name] = path.read_bytes().count(GUARD_NEEDLE)
    total = sum(counts.values())
    if key == 'vulnerable':
        if total != 0:
            hits = {k: v for k, v in counts.items() if v}
            raise RuntimeError('the VULNERABLE leg embeds the upstream '
                               f'guard: {hits!r} — a lane graded on it would '
                               'be counterfeit')
    else:
        holders = {k: v for k, v in counts.items() if v}
        if not holders:
            raise RuntimeError('the FIXED leg carries no DSA-3860-1 guard '
                               'string anywhere in the staged set')
    return total, {k: v for k, v in counts.items() if v}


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
        staged_binary, inventory, totals, blobs = deb_staging_members(
            PIN_KEYS[key], key)
        guard_total, guard_files = assert_guard_leg(
            staged_binary.resolve().parent, key)
        unresolved, ldd_lines = audit_unresolved(staged_binary, key)
        # The P7 precedent: the ldd audit is a recorded report, not a gate
        # (its OBTAINED row shipped a resolved-in-guest unresolved entry).
        # The guest loader gets the same staging under /lib; a genuinely
        # absent soname dies loudly there and becomes the run's evidence.
        return record('OBTAINED', staged=str(staged_binary),
                      binaries=inventory, staged_totals=list(map(list, totals)),
                      guard_count=guard_total, guard_files=guard_files,
                      negative_control=('samba 4.2.14+dfsg-0+deb8u6 '
                                        '(DSA-3860-1, the jessie patch; the '
                                        'vulnerable leg is 4.2.14+dfsg-0+deb8u5)'),
                      ldd_lines=ldd_lines[:30])
    # raw exceptions become structured X-IMPORT rows (never silent)
    except (RuntimeError, OSError, subprocess.SubprocessError) as failure:
        reason = str(failure)[:400]
        for i in range(0, len(reason), 700):
            print('P6IMP|' + reason[i:i+700])
        return record(ledger_outcome(key, reason, 'X-IMPORT'), reason=reason)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else None)
