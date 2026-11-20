#!/usr/bin/env python3
"""Issue-021 executable comparison of Cedar and OPA over one shared corpus.

Both engines must produce the same FINAL decision for every case, AND each
engine must show the case's expected OBSERVED classification (Cedar:
allow/deny/error; OPA: allow/deny), so an engine that crashes, returns
undefined or silently reclassifies a case fails the suite even when the final
decision folds to deny. Engine exceptions, unknown attributes, unavailable
context and schema violations fail closed to deny (INV-005). Determinism is
asserted with three full passes per engine. Forbidden IO is enforced at
check time AND at eval time via the restricted capabilities file, and the
http.send rejection is asserted causally (the policy parses under default
capabilities and is rejected only because http.send was removed).
"""

import hashlib
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CORPUS = ROOT / 'tests' / 'research' / 'policy-corpus'
DEST = ROOT / 'target' / 'research'
OPA = DEST / 'opa'
CEDAR_MANIFEST = ROOT / 'tests' / 'research' / 'cedar-eval' / 'Cargo.toml'
PASSES = 3
ENGINE_TIMEOUT_SECONDS = 120

# Builtin namespaces removed for the restricted OPA capabilities file. The
# evaluation policy uses none of them; a policy that does must fail both
# `opa check --capabilities` and `opa eval --capabilities`.
FORBIDDEN_BUILTIN_PREFIXES = (
    'http.', 'net.', 'opa.runtime', 'runtime.', 'crypto.', 'regex.',
    'glob.', 'time.parse', 'units.parse', 'semver.', 'urlquery.', 'graphql.',
    'print', 'trace', 'zip.', 'base64.', 'hex.', 'json.patch',
    'json.marshal_schema', 'uuid.', 'units.', 'time.now', 'time.clock',
    'time.date', 'graphql.',
)

VALID_OBSERVED = ('allow', 'deny', 'error', 'undefined')


def run(command, check=True, cwd=None, timeout=ENGINE_TIMEOUT_SECONDS):
    return subprocess.run(command, capture_output=True, text=True, check=check,
                          cwd=cwd, timeout=timeout)


def keep_builtin(builtin):
    """Pure filter, covered offline by tests/research/test_compare_harness.py."""
    name = builtin['name']
    return not any(name == prefix.rstrip('.') or name.startswith(prefix)
                   for prefix in FORBIDDEN_BUILTIN_PREFIXES)


def final_decision(observed):
    """Fail-closed final mapping: only an explicit allow allows (INV-005)."""
    return 'allow' if observed == 'allow' else 'deny'


def corpus_ids(cases):
    """Pure corpus gate, covered offline: reject empty corpora and duplicate ids."""
    if not cases:
        raise RuntimeError('corpus contains no cases; refusing a green empty report')
    ids = [case['id'] for case in cases]
    duplicates = sorted({case_id for case_id in ids if ids.count(case_id) > 1})
    if duplicates:
        raise RuntimeError(f'duplicate corpus case ids: {duplicates}')
    for case in cases:
        for engine in ('cedar', 'opa'):
            if case.get(engine) not in VALID_OBSERVED[:3]:
                raise RuntimeError(
                    f"case {case['id']} has no expected {engine} classification")
    return set(ids)


def write_input(case):
    handle = tempfile.NamedTemporaryFile('w', suffix='.json', delete=False)
    json.dump({key: case[key] for key in ('principal', 'action', 'resource', 'context')},
              handle)
    handle.close()
    return Path(handle.name)


def opa_eval(case, query, capabilities, extra=()):
    path = write_input(case)
    try:
        result = run([str(OPA), 'eval', '--format=json', '--capabilities', str(capabilities),
                      '--data', str(CORPUS / 'policy.rego'),
                      '--data', str(CORPUS / 'data.json'),
                      '--input', str(path), *extra, query], check=False)
    finally:
        path.unlink(missing_ok=True)
    if result.returncode != 0:
        return None, result.stderr.strip()[-200:]
    report = json.loads(result.stdout)
    expressions = report.get('result', [])
    if not expressions:
        # Undefined: Rego's silent classification, recorded distinctly.
        return 'undefined', None
    value = expressions[0].get('expressions', [{}])[0].get('value')
    if value is True:
        return 'allow', None
    if value is False:
        return 'deny', None
    return None, f'unexpected value: {value!r}'


def cedar_pass():
    result = run(['cargo', 'run', '--locked', '-q', '--manifest-path', str(CEDAR_MANIFEST),
                  '--', str(CORPUS)], timeout=600)
    return json.loads(result.stdout)


def resolved_cedar_version():
    """The resolved cedar-policy version from the separate crate's lockfile, so
    the report never relies on a hardcoded literal."""
    metadata = json.loads(run(['cargo', 'metadata', '--manifest-path', str(CEDAR_MANIFEST),
                               '--format-version', '1', '--no-deps'], timeout=120).stdout)
    # cargo metadata lists the workspace package; resolve via the lockfile.
    result = run(['cargo', 'tree', '--manifest-path', str(CEDAR_MANIFEST),
                  '-i', 'cedar-policy', '--prefix', 'none'], timeout=120)
    for line in result.stdout.splitlines():
        text = line.strip()
        if text.startswith('cedar-policy v'):
            return text.split(' v', 1)[1].split()[0]
    raise RuntimeError(f'cedar-policy version not resolved: {result.stdout[:200]}')


def opa_pass(cases, capabilities):
    out = []
    for case in cases:
        observed, error = opa_eval(case, 'data.sovereign.allow', capabilities)
        out.append(dict(id=case['id'], expect=case['expect'], observed=observed,
                        expected=case['opa'], error=error))
    return out


def restricted_capabilities():
    result = run([str(OPA), 'capabilities', '--current'])
    capabilities = json.loads(result.stdout)
    builtins = capabilities['builtins']
    kept = [builtin for builtin in builtins if keep_builtin(builtin)]
    removed = sorted(builtin['name'] for builtin in builtins if not keep_builtin(builtin))
    capabilities['builtins'] = kept
    path = DEST / 'capabilities-restricted.json'
    path.write_text(json.dumps(capabilities, indent=2))
    return path, len(kept), removed


def main():
    DEST.mkdir(parents=True, exist_ok=True)
    if not OPA.exists():
        raise RuntimeError('run scripts/research/prepare_policy_eval.py first')
    cases = json.loads((CORPUS / 'cases.json').read_text())['cases']
    ids = corpus_ids(cases)

    cedar_version = resolved_cedar_version()
    capabilities_path, kept, removed = restricted_capabilities()

    # Determinism: three full passes per engine must be identical.
    cedar_passes = [cedar_pass() for _ in range(PASSES)]
    opa_passes = [opa_pass(cases, capabilities_path) for _ in range(PASSES)]
    cedar_deterministic = all(pass_result == cedar_passes[0] for pass_result in cedar_passes)
    opa_deterministic = all(pass_result == opa_passes[0] for pass_result in opa_passes)

    # Id-set equality between engines and against the corpus.
    cedar_ids = {case['id'] for case in cedar_passes[0]['cases']}
    opa_ids = {case['id'] for case in opa_passes[0]}
    id_sets_match = cedar_ids == opa_ids == ids and len(cedar_ids) == len(cases)

    matched = True
    taxonomy_ok = True
    comparison = []
    cedar_by_id = {case['id']: case for case in cedar_passes[0]['cases']}
    for opa_case in opa_passes[0]:
        cedar_case = cedar_by_id[opa_case['id']]
        case = next(case for case in cases if case['id'] == opa_case['id'])
        cedar_final = final_decision(cedar_case['observed'])
        opa_final = final_decision(opa_case['observed'])
        engines_agree = cedar_final == opa_final == opa_case['expect']
        # The observed classification is a per-case tripwire, not advisory.
        cedar_taxonomy_ok = cedar_case['observed'] == case['cedar']
        opa_taxonomy_ok = opa_case['observed'] == opa_case['expected']
        matched &= engines_agree
        taxonomy_ok &= cedar_taxonomy_ok and opa_taxonomy_ok
        comparison.append(dict(
            id=opa_case['id'], expect=opa_case['expect'],
            cedar_final=cedar_final, cedar_observed=cedar_case['observed'],
            cedar_expected=case['cedar'], cedar_error=cedar_case['error'],
            cedar_taxonomy_ok=cedar_taxonomy_ok,
            opa_final=opa_final, opa_observed=opa_case['observed'],
            opa_expected=opa_case['expected'], opa_error=opa_case['error'],
            opa_taxonomy_ok=opa_taxonomy_ok,
            fail_closed_mapping=(cedar_case['observed'] == 'error'),
            engines_agree=engines_agree,
        ))

    # Forbidden IO, causally: http.rego must parse under DEFAULT capabilities
    # and be rejected only because the restricted file removes http.send.
    default_parse = run([str(OPA), 'check', str(CORPUS / 'http.rego')], check=False)
    if default_parse.returncode != 0:
        raise RuntimeError('http.rego must parse under default capabilities for the '
                           'restricted rejection to be causal: '
                           + default_parse.stderr.strip()[-200:])
    policy_accept = run([str(OPA), 'check', '--capabilities', str(capabilities_path),
                         str(CORPUS / 'policy.rego')], check=False)
    http_reject = run([str(OPA), 'check', '--capabilities', str(capabilities_path),
                       str(CORPUS / 'http.rego')], check=False)
    http_reject_names_builtin = http_reject.returncode != 0 and 'http.send' in http_reject.stderr
    if policy_accept.returncode != 0:
        raise RuntimeError('evaluation policy rejected by restricted capabilities: '
                           + policy_accept.stderr.strip()[-200:])

    # Exercise the undefined classification once: exact_context_shape has no
    # default, so the unavailable-context case is undefined for that query.
    unavailable = next(case for case in cases if case['id'] == 'error-unavailable-context-must-deny')
    undefined_observed, _ = opa_eval(unavailable, 'data.sovereign.exact_context_shape',
                                     capabilities_path)

    # Explainability sample: one OPA full explanation trace, bounded, single run.
    sample = next(case for case in cases if case['id'] == 'deny-create-over-limit')
    path = write_input(sample)
    try:
        explanation_result = run([str(OPA), 'eval', '--format=json', '--explain', 'full',
                                   '--capabilities', str(capabilities_path),
                                   '--data', str(CORPUS / 'policy.rego'),
                                   '--data', str(CORPUS / 'data.json'),
                                   '--input', str(path), 'data.sovereign.allow'], check=False)
    finally:
        path.unlink(missing_ok=True)
    explanation = None
    if explanation_result.returncode == 0:
        explanation = json.loads(explanation_result.stdout)
        if explanation.get('result'):
            for entry in explanation['result']:
                entry.pop('expressions', None)

    # WASM bundle: evidence that the OPA-to-Rust path exists and its artifact
    # shape; loading it in Rust is a WASM-runtime dependency and stays UNKNOWN.
    wasm_ok = False
    wasm_digest = None
    with tempfile.TemporaryDirectory() as directory:
        bundle = Path(directory) / 'bundle.tar.gz'
        build = run([str(OPA), 'build', '-t', 'wasm', '-e', 'sovereign/allow',
                     '--capabilities', str(capabilities_path),
                     '-o', str(bundle), str(CORPUS / 'policy.rego'),
                     str(CORPUS / 'data.json')], check=False, cwd=str(CORPUS))
        if build.returncode == 0 and bundle.exists():
            wasm_ok = True
            wasm_digest = hashlib.sha256(bundle.read_bytes()).hexdigest()

    started = time.time()
    report = dict(
        opa=str(OPA),
        cedar=dict(embedding='cedar-policy in-process', version=cedar_version,
                   locked=True, schema_validation_errors=cedar_passes[0]['policy_schema_validation_errors'],
                   policy_validation_passed=cedar_passes[0]['policy_validation_passed'],
                   bad_policy_rejected=cedar_passes[0]['bad_policy_rejected_by_validator'],
                   http_parse_fails=bool(cedar_passes[0]['http_parse_failure'])),
        opa_capabilities=dict(kept_builtins=kept, removed_builtins=len(removed),
                              removed_names=removed,
                              capabilities_file=str(capabilities_path),
                              evaluation_policy_accepted=True,
                              http_reject_names_builtin=http_reject_names_builtin,
                              http_send_rejected=http_reject.returncode != 0),
        determinism=dict(passes=PASSES, cedar=cedar_deterministic, opa=opa_deterministic),
        corpus=dict(cases=len(cases), id_sets_match=id_sets_match),
        taxonomy_gates_ok=taxonomy_ok,
        undefined_probe=dict(case='error-unavailable-context-must-deny',
                             query='data.sovereign.exact_context_shape',
                             observed=undefined_observed,
                             expected='undefined'),
        wasm_bundle=dict(built=wasm_ok, sha256=wasm_digest),
        comparison=comparison,
        all_expectations_matched=matched,
        opa_explain_sample=explanation,
        cedar_matching_policies={case['id']: case['matching_policies']
                                 for case in cedar_passes[0]['cases']},
        elapsed_seconds=round(time.time() - started, 1),
    )
    path = DEST / 'issue021-report.json'
    path.write_text(json.dumps(report, indent=2))
    summary = dict(
        all_expectations_matched=matched, taxonomy_gates_ok=taxonomy_ok,
        corpus=len(cases), id_sets_match=id_sets_match,
        determinism=dict(cedar=cedar_deterministic, opa=opa_deterministic),
        cedar_http_parse_fails=report['cedar']['http_parse_fails'],
        cedar_bad_policy_rejected=report['cedar']['bad_policy_rejected'],
        cedar_validation_passed=report['cedar']['policy_validation_passed'],
        opa_http_send_rejected=report['opa_capabilities']['http_send_rejected'],
        http_reject_names_builtin=http_reject_names_builtin,
        opa_builtins=dict(kept=kept, removed=len(removed)),
        undefined_probe=undefined_observed,
        wasm_bundle_built=wasm_ok,
        report=str(path))
    print(json.dumps(summary))
    ok = (matched and taxonomy_ok and id_sets_match and len(cases) > 0
          and cedar_deterministic and opa_deterministic
          and report['cedar']['http_parse_fails']
          and report['cedar']['bad_policy_rejected']
          and report['cedar']['policy_validation_passed']
          and report['opa_capabilities']['http_send_rejected']
          and http_reject_names_builtin
          and undefined_observed == 'undefined'
          and wasm_ok)
    return 0 if ok else 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, RuntimeError, subprocess.SubprocessError, subprocess.TimeoutExpired) as error:
        print(f'POLICY ENGINE COMPARISON FAILED: {error!r}', file=sys.stderr)
        sys.exit(1)
