#!/usr/bin/env python3
"""Build the Rust ingress driver and bind it to current sources and bridge image."""

import json
import os
import subprocess

from prepare import DEST, ROOT, digest
from prepare_bridge import INPUTS as BRIDGE_INPUTS, verify as verify_bridge

INPUTS = sorted(set(BRIDGE_INPUTS + ['scripts/kvm/prepare_ingress.py',
                                   'crates/transport/src/bin/ingress-harness.rs']))


def inputs():
    return {name: digest((ROOT / name).read_bytes()) for name in INPUTS}


def verify():
    bridge = verify_bridge()
    report = json.loads((DEST / 'ingress-prepared.json').read_text())
    if report['inputs'] != inputs() or report['bridge_outputs'] != bridge['outputs']:
        raise RuntimeError('Stale ingress inputs or bridge image')
    if report['driver_sha256'] != digest((DEST / 'ingress-harness').read_bytes()):
        raise RuntimeError('Ingress driver checksum mismatch')
    return report


def main():
    (DEST / 'ingress-prepared.json').unlink(missing_ok=True)
    bridge = verify_bridge()
    source = inputs()
    subprocess.run(['cargo', 'build', '--locked', '-p', 'sovereign-transport',
                    '--bin', 'ingress-harness'], cwd=ROOT, check=True)
    binary = (ROOT / 'target/debug/ingress-harness').read_bytes()
    if inputs() != source:
        raise RuntimeError('Ingress source changed during build')
    stage = DEST / 'ingress-harness.new'
    stage.write_bytes(binary)
    stage.chmod(0o755)
    os.replace(stage, DEST / 'ingress-harness')
    report = dict(inputs=source, bridge_outputs=bridge['outputs'], driver_sha256=digest(binary),
                  rustc=subprocess.check_output(['rustc', '--version'], text=True).strip())
    (DEST / 'ingress-prepared.json').write_text(json.dumps(report, indent=2) + '\n')
    verify()
    print(json.dumps(report))


if __name__ == '__main__':
    main()
