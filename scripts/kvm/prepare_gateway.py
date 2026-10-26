#!/usr/bin/env python3
"""Build the Rust gateway driver and bind it to current sources and bridge image."""

import json
import os
import subprocess

from prepare import DEST, ROOT, digest
from prepare_bridge import INPUTS as BRIDGE_INPUTS, verify as verify_bridge

INPUTS = sorted(set(BRIDGE_INPUTS + ['scripts/kvm/prepare_gateway.py',
                                   'crates/transport/src/bin/gateway-harness.rs']))


def inputs():
    return {name: digest((ROOT / name).read_bytes()) for name in INPUTS}


def verify():
    bridge = verify_bridge()
    report = json.loads((DEST / 'gateway-prepared.json').read_text())
    if report['inputs'] != inputs() or report['bridge_outputs'] != bridge['outputs']:
        raise RuntimeError('Stale gateway inputs or bridge image')
    if report['driver_sha256'] != digest((DEST / 'gateway-harness').read_bytes()):
        raise RuntimeError('Gateway driver checksum mismatch')
    return report


def main():
    (DEST / 'gateway-prepared.json').unlink(missing_ok=True)
    bridge = verify_bridge()
    source = inputs()
    subprocess.run(['cargo', 'build', '--locked', '-p', 'sovereign-transport',
                    '--bin', 'gateway-harness'], cwd=ROOT, check=True)
    binary = (ROOT / 'target/debug/gateway-harness').read_bytes()
    if inputs() != source:
        raise RuntimeError('Gateway source changed during build')
    stage = DEST / 'gateway-harness.new'
    stage.write_bytes(binary)
    stage.chmod(0o755)
    os.replace(stage, DEST / 'gateway-harness')
    report = dict(inputs=source, bridge_outputs=bridge['outputs'], driver_sha256=digest(binary),
                  rustc=subprocess.check_output(['rustc', '--version'], text=True).strip())
    (DEST / 'gateway-prepared.json').write_text(json.dumps(report, indent=2) + '\n')
    verify()
    print(json.dumps(report))


if __name__ == '__main__':
    main()
