#!/usr/bin/env python3
"""Build the Rust connector driver (issue #358) and bind it to current sources and bridge image."""

import json
import os
import subprocess

from prepare import DEST, ROOT, digest
from prepare_bridge import INPUTS as BRIDGE_INPUTS, verify as verify_bridge

INPUTS = sorted(set(BRIDGE_INPUTS + ['scripts/kvm/prepare_connector.py',
                                   'crates/transport/src/bin/connector-harness.rs']))


def inputs():
    return {name: digest((ROOT / name).read_bytes()) for name in INPUTS}


def verify():
    bridge = verify_bridge()
    report = json.loads((DEST / 'connector-prepared.json').read_text())
    if report['inputs'] != inputs() or report['bridge_outputs'] != bridge['outputs']:
        raise RuntimeError('Stale connector inputs or bridge image')
    if report['driver_sha256'] != digest((DEST / 'connector-harness').read_bytes()):
        raise RuntimeError('Connector driver checksum mismatch')
    return report


def main():
    (DEST / 'connector-prepared.json').unlink(missing_ok=True)
    bridge = verify_bridge()
    source = inputs()
    subprocess.run(['cargo', 'build', '--locked', '-p', 'sovereign-transport',
                    '--bin', 'connector-harness'], cwd=ROOT, check=True)
    binary = (ROOT / 'target/debug/connector-harness').read_bytes()
    if inputs() != source:
        raise RuntimeError('Connector source changed during build')
    stage = DEST / 'connector-harness.new'
    stage.write_bytes(binary)
    stage.chmod(0o755)
    os.replace(stage, DEST / 'connector-harness')
    report = dict(inputs=source, bridge_outputs=bridge['outputs'], driver_sha256=digest(binary),
                  rustc=subprocess.check_output(['rustc', '--version'], text=True).strip())
    (DEST / 'connector-prepared.json').write_text(json.dumps(report, indent=2) + '\n')
    verify()
    print(json.dumps(report))


if __name__ == '__main__':
    main()
