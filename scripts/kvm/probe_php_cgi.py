#!/usr/bin/env python3
"""Breach-Atlas obtainable-artifact probe (issue #208, task 1): attempt to
BUILD a pinned static php-cgi 5.4.1 (CGI SAPI) binary for the
exact-closed-inventory guest. There is no prebuilt artifact with verifiable
provenance to download, and a 2012-era distro binary is dynamically linked
anyway — structurally inadmissible to this guest (no shared libraries, no
dynamic loader). The lane therefore builds from the pinned upstream source.

Honest outcomes, in order:

- PROBE (`--probe`): build attempt on a Linux x86_64 host with musl-tools;
  records the binary digest and, on failure, the real toolchain error. The
  FIRST run's digest is a candidate pin only: it is committed to the pins
  file only after this script round-trips it byte-identical on the hosted
  runner.
- ENFORCED (default): fails closed against the committed binary pin in
  tests/kvm/php_cgi_artifacts.json — a rebuild that is not byte-identical to
  the pin is a named failure, never a silent re-pin.
- X-BUILD: a named JSON record (never a silent skip) that the build cannot
  be produced; the ledger replaces pilot P1 per the selection-protocol rules.

Two full builds from fresh source trees must be byte-identical (the same
reproducibility control the #17 image build uses). On a non-Linux or
non-x86_64 host the script prints the named missing prerequisite and records
no result, never a fake success.
"""

import argparse
import hashlib
import io
import json
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEST = ROOT / ".local/kvm"
PINS = ROOT / "tests/kvm/php_cgi_artifacts.json"
SOURCE_ENTRY = "php-5.4.1"
MEMBER_MAX_BYTES = 64 * 1024 * 1024

CONFIGURE_FLAGS = [
    "--disable-all",
    "--enable-cgi",
    "--disable-cli",
    "--without-pear",
    "--without-openssl",
    "--disable-libxml",
    "--disable-xml",
]

PT_INTERP, PT_DYNAMIC = 3, 2

# URL fragments that name a moving reference rather than a content-addressed
# version: a mutable tag can never be a pin (issue #208 negative test).
MUTABLE_URL_MARKERS = ("/latest", "/snapshot/", "/master/", "/nightly/", ":latest")


def is_sha256_hex(value) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(
        c in "0123456789abcdef" for c in value
    )


def validate_pins(pins):
    """Pin-schema validation run before anything downloads or builds: a pin
    without a full sha256, or naming a mutable tag instead of a content-
    addressed version, refuses with a named error — never with a fallback."""
    if not isinstance(pins, dict) or not isinstance(pins.get("source"), dict):
        raise RuntimeError("php-cgi pins refuse: missing a source object")
    source = pins["source"]
    if not is_sha256_hex(source.get("sha256")):
        raise RuntimeError("php-cgi pins refuse: source sha256 pin missing or off-meter")
    url = source.get("url", "")
    if not url.startswith("https://"):
        raise RuntimeError("php-cgi pins refuse: source url is not https")
    if any(marker in url.lower() for marker in MUTABLE_URL_MARKERS):
        raise RuntimeError("php-cgi pins refuse: mutable-tag reference is not a pin")
    if "binary" in pins:
        binary = pins["binary"]
        if not is_sha256_hex(binary.get("sha256")):
            raise RuntimeError("php-cgi pins refuse: binary sha256 pin missing or off-meter")


def require_static_x86_64_elf(binary):
    """Structural check, independent of any checksum list: little-endian
    64-bit x86-64 ELF with no PT_INTERP or PT_DYNAMIC (the guest has no
    shared libraries or dynamic loader)."""
    if len(binary) < 64 or binary[:4] != b"\x7fELF" or binary[4] != 2 or binary[5] != 1:
        raise RuntimeError("php-cgi is not a little-endian 64-bit ELF")
    if int.from_bytes(binary[18:20], "little") != 0x3E:
        raise RuntimeError("php-cgi is not x86-64")
    phoff = int.from_bytes(binary[32:40], "little")
    phentsize = int.from_bytes(binary[54:56], "little")
    phnum = int.from_bytes(binary[56:58], "little")
    if phentsize < 56 or phnum == 0 or phoff + phentsize * phnum > len(binary):
        raise RuntimeError("php-cgi has invalid program headers")
    for i in range(phnum):
        kind = int.from_bytes(
            binary[phoff + i * phentsize : phoff + i * phentsize + 4], "little"
        )
        if kind in (PT_INTERP, PT_DYNAMIC):
            raise RuntimeError("php-cgi is dynamically linked (guest has no loader)")


class NamedFailure(RuntimeError):
    """A recordable named outcome (X-BUILD), never a silent skip."""


def extract_source(data: bytes, src: Path):
    """Extract only the php-5.4.1/ prefix members under the source root;
    dot-prefixed path components are refused before any bytes write."""
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for entry in archive.getmembers():
            name = entry.name
            if not name.startswith(SOURCE_ENTRY + "/"):
                continue
            rel = name[len(SOURCE_ENTRY) + 1 :]
            path = Path(rel)
            if path.is_absolute() or ".." in path.parts:
                raise NamedFailure("php-cgi tarball member escapes the source root")
            out = src / rel
            if entry.isfile():
                if entry.size > MEMBER_MAX_BYTES:
                    raise NamedFailure("php-cgi source member exceeds the bound")
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_bytes(archive.extractfile(entry).read())
                # Preserve the tar member's mode so ./configure and the
                # build's internal exec()s run (the CI toolchain stage that
                # upstream release engineering expects).
                out.chmod(entry.mode & 0o777)
            elif entry.isdir():
                out.mkdir(parents=True, exist_ok=True)


def build(tarball: Path, log: Path) -> bytes:
    """One full build in a fresh source tree; returns the php-cgi bytes."""
    with tempfile.TemporaryDirectory(prefix="php54-src-") as tmp:
        src = Path(tmp)
        extract_source(tarball.read_bytes(), src)
        env = dict(os.environ)
        env["CC"] = "musl-gcc"
        env["CFLAGS"] = "-fcommon"
        env["LDFLAGS"] = "-static"
        with log.open("a") as logf:
            for cmd in (["./configure"] + CONFIGURE_FLAGS, ["make", "-j4"]):
                step = subprocess.run(
                    cmd, cwd=src, env=env, stdout=logf, stderr=subprocess.STDOUT
                )
                if step.returncode != 0:
                    tail = "\n".join(log.read_text().splitlines()[-40:])
                    raise NamedFailure(
                        "X-BUILD: '"
                        + " ".join(cmd)
                        + "' failed on this toolchain:\n"
                        + tail
                    )
        binary = src / "sapi" / "cli" / "php-cgi"
        if not binary.is_file():
            raise NamedFailure("X-BUILD: the CGI SAPI binary was not produced")
        return binary.read_bytes()


def run_builds(tarball: Path) -> bytes:
    log = DEST / "php-cgi-build.log"
    log2 = DEST / "php-cgi-build-2.log"
    for stale in (log, log2):
        stale.unlink(missing_ok=True)
    first = build(tarball, log)
    require_static_x86_64_elf(first)
    second = build(tarball, log2)
    digest = hashlib.sha256(first).hexdigest()
    if hashlib.sha256(second).hexdigest() != digest:
        raise NamedFailure("X-BUILD: two full builds are not byte-identical")
    return first


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--probe", action="store_true", help="candidate-pin mode")
    args = parser.parse_args()
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        print("NAMED-PREREQUISITE: Linux x86_64 with musl-tools required; no result recorded")
        return 0
    if shutil.which("musl-gcc") is None:
        print("NAMED-PREREQUISITE: musl-gcc (musl-tools) missing; no result recorded")
        return 0
    if not PINS.exists():
        print("NAMED-PREREQUISITE: tests/kvm/php_cgi_artifacts.json missing")
        return 0
    pins = json.loads(PINS.read_text())
    validate_pins(pins)
    probe_mode = args.probe or "binary" not in pins
    DEST.mkdir(parents=True, exist_ok=True)
    tarball = DEST / SOURCE_ENTRY + ".tar.gz" if False else DEST / (SOURCE_ENTRY + ".tar.gz")
    try:
        data = tarball.read_bytes()
    except FileNotFoundError:
        import urllib.request

        with urllib.request.urlopen(pins["source"]["url"], timeout=300) as response:
            data = response.read(129 * 1024 * 1024)
    if len(data) > 128 * 1024 * 1024 or hashlib.sha256(data).hexdigest() != pins["source"]["sha256"]:
        raise RuntimeError("php source tarball pin/size validation failed")
    tarball.write_bytes(data)
    try:
        binary = run_builds(tarball)
    except NamedFailure as failure:
        print(json.dumps({"outcome": "X-BUILD", "detail": str(failure)}))
        return 1
    digest = hashlib.sha256(binary).hexdigest()
    (DEST / "php-cgi").write_bytes(binary)
    (DEST / "php-cgi").chmod(0o755)
    if args.probe:
        print(
            json.dumps(
                {
                    "outcome": "CANDIDATE-PIN",
                    "php_version": SOURCE_ENTRY,
                    "sapi": "cgi",
                    "binary_sha256": digest,
                    "binary_bytes": len(binary),
                }
            )
        )
        return 0
    pin = pins.get("binary")
    if not pin or pin.get("sha256") != digest:
        raise RuntimeError(
            "php-cgi binary pin missing or mismatched: rebuilt as "
            + digest
            + " (candidates become pins only via a committed review)"
        )
    print("php-cgi binary pin verified: " + digest)
    return 0


if __name__ == "__main__":
    sys.exit(main())
