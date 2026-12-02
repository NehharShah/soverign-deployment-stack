#!/usr/bin/env python3
"""Issue-049 preparation: download and verify the pinned TLC (tla2tools)
release. The digest is pinned so the formal experiment can only run on
the reviewed toolchain; a digest mismatch is a failure, never a skip."""

import hashlib
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEST = ROOT / '.local' / 'research'
TLC_URL = 'https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar'
TLC_SHA256 = '936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88'


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify() -> dict:
    jar = DEST / 'tla2tools.jar'
    if not jar.exists():
        raise RuntimeError(f'missing pinned TLC at {jar}')
    observed = digest(jar)
    if observed != TLC_SHA256:
        raise RuntimeError('tla2tools.jar digest mismatch; refusing to run the model')
    return dict(url=TLC_URL, sha256=observed, bytes=jar.stat().st_size)


def main() -> int:
    DEST.mkdir(parents=True, exist_ok=True)
    jar = DEST / 'tla2tools.jar'
    if jar.exists() and digest(jar) == TLC_SHA256:
        print('tla2tools already pinned and verified')
    else:
        staging = DEST / 'tla2tools.jar.new'
        urllib.request.urlretrieve(TLC_URL, staging)
        staging.replace(jar)
    report = verify()
    print(f"tla2tools pinned: {report['sha256']}")
    return 0


if __name__ == '__main__':
    sys.exit(main())
