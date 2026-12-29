#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$PWD/.local/ci/bin:$PATH"
actionlint
git ls-files -z -- '*.sh' | xargs -0 -r shellcheck --severity=style
rumdl check .
python3 - <<'PY'
import json
import pathlib
import subprocess
import tomllib

paths = subprocess.check_output(['git', 'ls-files', '-z']).decode().split('\0')
for name in filter(None, paths):
    path = pathlib.Path(name)
    if path.suffix == '.json':
        json.loads(path.read_text())
    elif path.suffix == '.toml' or path.name == 'Cargo.lock':
        tomllib.loads(path.read_text())
print('Tracked JSON, TOML and Cargo.lock parsed successfully.')
PY
python3 scripts/ci_checks.py --self-test
