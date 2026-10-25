#!/usr/bin/env python3
"""Prepare checksum-pinned upstream tools and a reproducible boot-only initramfs."""

import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import tarfile
import tempfile
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
DEST = ROOT / ".local/kvm"
LOCK = ROOT / "tests/kvm/artifacts.json"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def verified_download(pin, destination):
    # Cached bytes are rechecked; an altered cache never changes the expected pin.
    if destination.exists():
        data = destination.read_bytes()
    else:
        with urllib.request.urlopen(pin["url"], timeout=60) as response:
            data = response.read(128 * 1024 * 1024 + 1)
    if len(data) > 128 * 1024 * 1024 or digest(data) != pin["sha256"]:
        raise RuntimeError("Artifact checksum/size validation failed: " + destination.name)
    destination.write_bytes(data)
    return data


def member(data, name):
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        entry = archive.getmember(name)
        if not entry.isfile() or entry.size > 64 * 1024 * 1024:
            raise RuntimeError("Invalid archive member: " + name)
        return archive.extractfile(entry).read()


def initramfs(busybox, init, extras=()):
    """Canonical uncompressed newc archive: fixed order, uid/gid, inode and mtime."""
    entries = [(name, stat.S_IFDIR | 0o755, b"", 0, 0)
               for name in ["bin", "dev", "proc", "sys"]]
    entries += [("dev/console", stat.S_IFCHR | 0o600, b"", 5, 1),
                ("bin/busybox", stat.S_IFREG | 0o755, busybox, 0, 0),
                ("init", stat.S_IFREG | 0o755, init, 0, 0)]
    entries += [(name, stat.S_IFREG | 0o755, data, 0, 0) for name, data in extras]
    entries += [("TRAILER!!!", 0, b"", 0, 0)]
    output = bytearray()
    for inode, (name, mode, data, major, minor) in enumerate(entries, 1):
        encoded = name.encode() + b"\0"
        fields = [inode, mode, 0, 0, 1, 0, len(data), 0, 0, major, minor, len(encoded), 0]
        output += b"070701" + "".join(f"{value:08x}" for value in fields).encode() + encoded
        output += b"\0" * (-len(output) % 4)
        output += data
        output += b"\0" * (-len(output) % 4)
    return bytes(output)


def main():
    DEST.mkdir(parents=True, exist_ok=True)
    pins = json.loads(LOCK.read_text())
    with tempfile.TemporaryDirectory(dir=DEST) as staging:
        stage = Path(staging)
        archive = verified_download(pins["firecracker"], DEST / "firecracker.tgz")
        prefix = "release-v1.17.0-x86_64/"
        for binary in ["firecracker", "jailer"]:
            data = member(archive, prefix + binary + "-v1.17.0-x86_64")
            (stage / binary).write_bytes(data)
            (stage / binary).chmod(0o755)
        (stage / "vmlinux").write_bytes(verified_download(pins["kernel"], DEST / "kernel.bin"))
        verified_download(pins["busybox"], DEST / "busybox.deb")
        data = subprocess.check_output(["dpkg-deb", "--fsys-tarfile", str(DEST / "busybox.deb")])
        busybox = member(data, "./usr/bin/busybox")
        init = (ROOT / "tests/kvm/guest-init.sh").read_bytes()
        image = initramfs(busybox, init)
        if image != initramfs(busybox, init):
            raise RuntimeError("Non-deterministic fixture archive")
        expected = pins["initramfs"]["sha256"]
        if digest(image) != expected:
            raise RuntimeError("Guest fixture does not match its committed digest")
        (stage / "initramfs.cpio").write_bytes(image)
        hashes = {p.name: digest(p.read_bytes()) for p in stage.iterdir()}
        for path in stage.iterdir():
            os.replace(path, DEST / path.name)
        (DEST / "prepared.json").write_text(json.dumps(hashes, indent=2) + "\n")
    print(json.dumps({"prepared": hashes, "fixture_status": "boot-only, no production image claim"}))


if __name__ == "__main__":
    main()
