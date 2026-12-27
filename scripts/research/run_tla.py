#!/usr/bin/env python3
"""Issue-049 TLC experiment: run the pinned TLC on the GrantLifecycle
model in BOTH variants and record exactly the outcomes the issue needs:

- Strong model (WEAK_RENEW = FALSE): every invariant must hold over the
  full bounded state space; TLC terminates with no errors.
- Weakened model (WEAK_RENEW = TRUE): TLC MUST produce a counterexample
  to the settlement-accounting invariant (CountMatchesSettled) - the
  trace is preserved verbatim under target/research/issue049/.

Any other combination (strong violation, weakened pass, tooling absent)
fails the run. Exit 0 means exactly: these two TLC outcomes recorded
with the pinned toolchain (the offline mirror is a separate gate, run
by the CI job's unittest step and by ./scripts/check.sh on Linux).
Model bounds live in the .cfg constants and the module docstring; the
claims never extend beyond those bounds (INV-014)."""

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TLC = ROOT / '.local' / 'research' / 'tla2tools.jar'
TLA_DIR = ROOT / 'tests' / 'research' / 'tla'
OUTPUT = ROOT / 'target' / 'research' / 'issue049'
# scripts/research carries its own root (issue-259 convention: a
# single insert above the first cross-module import, no noqa)
sys.path.insert(0, str(ROOT / 'scripts' / 'research'))
from prepare_tla import verify as verify_tla

MODELS = [dict(name='strong', module='GrantLifecycle.tla', out='issue049',
               cfg='GrantLifecycleStrong.cfg', expect='invariants_hold'),
          dict(name='weakened', module='GrantLifecycle.tla', out='issue049',
               cfg='GrantLifecycleWeakened.cfg',
               expect='counterexample', invariant='CountMatchesSettled'),
          dict(name='ownership-strong', module='GrantOwnership.tla', out='issue293',
               cfg='GrantOwnershipStrong.cfg', expect='invariants_hold'),
          dict(name='ownership-weakened', module='GrantOwnership.tla', out='issue293',
               cfg='GrantOwnershipWeakened.cfg',
               expect='counterexample', invariant='BudgetBounds')]


def run_tlc(cfg: str, module: str) -> tuple[int, str, str]:
    completed = subprocess.run(
        ['java', '-cp', str(TLC), 'tlc2.TLC', '-deadlock',
         '-config', cfg, module],
        capture_output=True, text=True, timeout=900, cwd=str(TLA_DIR))
    return completed.returncode, completed.stdout, completed.stderr


def tlc_summary(output: str) -> dict:
    checks = re.findall(r'Invariant (@?\w+) is violated\.', output)
    finished_cleanly = 'No error has been found' in output or ('Errors: 0' in output and 'violated' not in output)
    return dict(violated_invariants=sorted(set(checks)), finished_cleanly=finished_cleanly)


def main() -> int:
    OUTPUT.mkdir(parents=True, exist_ok=True)
    pinned = verify_tla()
    java = subprocess.run(['java', '-version'], capture_output=True, text=True)
    if java.returncode != 0:
        print('java is required to drive TLC and is absent: this is a failure, '
              'never a skip (INV-014). Install a JRE or run the offline mirror '
              'tests/research/test_grant_lifecycle_model.py.', file=sys.stderr)
        return 1
    results = []
    ok = True
    for model in MODELS:
        rc, out, err = run_tlc(model['cfg'], model['module'])
        summary = tlc_summary(out + err)
        # Persist both streams: a crash's message must survive into the
        # artifacts, not just the parsed summary.
        out_dir = OUTPUT.parent / model['out']
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / (model['name'] + '-tlc.txt')).write_text(out + '\n===== stderr =====\n' + err)
        if model['expect'] == 'invariants_hold':
            good = rc == 0 and summary['finished_cleanly'] and not summary['violated_invariants']
        else:
            # The weakened variant MUST violate its recorded invariant,
            # with the counterexample trace preserved verbatim.
            good = model['invariant'] in summary['violated_invariants']
            markers = '\n'.join(line for line in (out + err).splitlines()
                                 if re.match(r"^\s*\d+:", line) or 'Back to state' in line)
            (out_dir / 'counterexample-trace.txt').write_text(markers + '\n')
        results.append(dict(model=model['name'], module=model['module'],
                            cfg=model['cfg'], returncode=rc, **summary))
        if not good:
            ok = False
    report = dict(issue='049 #293', toolchain=pinned, models=results,
                  scope='bounded GrantLifecycle and GrantOwnership models; '
                        'no model-wide claim beyond the recorded constants '
                        'and bounds')
    (OUTPUT / 'tla-report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps(results, indent=2))
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
