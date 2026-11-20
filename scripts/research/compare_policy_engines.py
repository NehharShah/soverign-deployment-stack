#!/usr/bin/env python3
"""Issue-021 executable comparison of Cedar and OPA over one shared corpus.

Both engines must produce the same FINAL decision for every case; engine
exceptions, unknown attributes, unavailable context and schema violations fail
closed to deny (INV-005). The harness records each engine's own observed
classification (Cedar: allow/deny/error; OPA: allow/deny/undefined) because the
error TAXONOMY differs and hiding it would overstate equivalence (INV-014).
Determinism is asserted with three full passes per engine. Forbidden IO is
enforced executably: a restricted capabilities file must accept the evaluation
policy and reject an http.send policy; Cedar must refuse to parse IO at all.
"""

import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CORPUS = ROOT / 'tests' / 'research' / 'policy-corpus'
DEST = ROOT / 'target' / 'research'
OPA = DEST / 'opa'
CEDAR_MANIFEST = ROOT / 'tests' / 'research' / 'cedar-eval' / 'Cargo.toml'
PASSES = 3

# Builtin namespaces removed for the restricted OPA capabilities file. The
# evaluation policy uses none of them; a policy that does must fail opa check.
FORBIDDEN_BUILTIN_PREFIXES = (
    'http.', 'net.', 'opa.runtime', 'runtime.', 'crypto.x509', 'regex.',
    'glob.', 'time.parse', 'units.parse', 'semver.', 'urlquery.', 'graphql.',
    'print', 'trace', 'zip.', 'base64.', 'hex.', 'json.marshal_schema',
    'uuid.rfc4122', 'uuid.,', 'crypto.md5', 'crypto.sha1', 'crypto.sha256',
)


def run(command, check=True, cwd=None):
    return subprocess.run(command, capture_output=True, text=True, check=check, cwd=cwd)


def opa_eval(case, query, extra=()):
    with tempfile.NamedTemporaryFile('w', suffix='.json', delete=False) as handle:
        json.dump({key: case[key] for key in ('principal', 'action', 'resource', 'context')},
                  handle, indent=None)
        path = handle.name
    try:
        result = run([str(OPA), 'eval', '--fail-defined' if False else '--format=json',
                      '--data', str(CORPUS / 'policy.rego'),
                      '--data', str(CORPUS / 'data.json'),
                      '--input', path, *extra, query], check=False)
    finally:
        Path(path).unlink(missing_ok=True)
    if result.returncode != 0:
        return None, result.stderr.strip()[-200:]
    report = json.loads(result.stdout)
    expressions = report.get('result', [])
    if not expressions:
        # Undefined: Rego's silent denial, recorded distinctly from deny.
        return 'undefined', None
    value = expressions[0].get('expressions', [{}])[0].get('value')
    if value is True:
        return 'allow', None
    if value is False:
        return 'deny', None
    return None, f'unexpected value: {value!r}'


def cedar_pass():
    result = run(['cargo', 'run', '-q', '--manifest-path', str(CEDAR_MANIFEST), '--',
                  str(CORPUS)])
    return json.loads(result.stdout)


def opa_pass(cases):
    out = []
    for case in cases:
        observed, error = opa_eval(case, 'data.sovereign.allow')
        out.append(dict(id=case['id'], expect=case['expect'], observed=observed, error=error))
    return out


def restricted_capabilities():
    result = run([str(OPA), 'capabilities', '--current'])
    capabilities = json.loads(result.stdout)
    kept = [builtin for builtin in capabilities['builtins']
            if not any(builtin['name'] == prefix.rstrip('.,')
                       or builtin['name'].startswith(prefix)
                       for prefix in FORBIDDEN_BUILTIN_PREFIXES)]
    capabilities['builtins'] = kept
    path = DEST / 'capabilities-restricted.json'
    path.write_text(json.dumps(capabilities, indent=2))
    return path, len(kept), capabilities.get('features', [])


def main():
    DEST.mkdir(parents=True, exist_ok=True)
    if not OPA.exists():
        raise RuntimeError('run scripts/research/prepare_policy_eval.py first')
    cases = json.loads((CORPUS / 'cases.json').read_text())['cases']

    # Determinism: three full passes per engine must be identical.
    cedar_passes = [cedar_pass() for _ in range(PASSES)]
    opa_passes = [opa_pass(cases) for _ in range(PASSES)]
    cedar_deterministic = all(
        pass_result == cedar_passes[0]
        for pass_result in cedar_passes
    )
    opa_deterministic = all(pass_result == opa_passes[0] for pass_result in opa_passes)

    # Fail-closed final mapping: Cedar error and OPA undefined both deny.
    comparison = []
    matched = True
    cedar_by_id = {case['id']: case for case in cedar_passes[0]['cases']}
    for opa_case in opa_passes[0]:
        cedar_case = cedar_by_id[opa_case['id']]
        cedar_final = 'allow' if cedar_case['observed'] == 'allow' else 'deny'
        opa_final = 'allow' if opa_case['observed'] == 'allow' else 'deny'
        engines_agree = cedar_final == opa_final == opa_case['expect']
        matched &= engines_agree
        comparison.append(dict(
            id=opa_case['id'], expect=opa_case['expect'],
            cedar_final=cedar_final, cedar_observed=cedar_case['observed'],
            cedar_error=cedar_case['error'],
            opa_final=opa_final, opa_observed=opa_case['observed'],
            opa_error=opa_case['error'],
            fail_closed_mapping=(cedar_case['observed'] == 'error') or (opa_case['observed'] == 'undefined'),
            engines_agree=engines_agree,
        ))

    # Forbidden IO, enforced executably on both engines.
    capabilities_path, kept, features = restricted_capabilities()
    policy_accept = run([str(OPA), 'check', '--capabilities', str(capabilities_path),
                         str(CORPUS / 'policy.rego')], check=False)
    http_reject = run([str(OPA), 'check', '--capabilities', str(capabilities_path),
                       str(CORPUS / 'http.rego')], check=False)
    if policy_accept.returncode != 0:
        raise RuntimeError('evaluation policy rejected by restricted capabilities: '
                           + policy_accept.stderr.strip()[-200:])

    # Explainability samples: one OPA full explanation, bounded.
    sample = next(case for case in cases if case['id'] == 'deny-create-over-limit')
    observed, _ = opa_eval(sample, 'data.sovereign.allow', extra=['--explain', 'full'])
    explanation = None
    with tempfile.NamedTemporaryFile('w', suffix='.json', delete=False) as handle:
        json.dump({key: sample[key] for key in ('principal', 'action', 'resource', 'context')},
                  handle)
        path = handle.name
    explanation_result = run([str(OPA), 'eval', '--format=json', '--explain', 'full',
                               '--data', str(CORPUS / 'policy.rego'),
                               '--data', str(CORPUS / 'data.json'),
                               '--input', path, 'data.sovereign.allow'], check=False)
    Path(path).unlink(missing_ok=True)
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
                     '-o', str(bundle), str(CORPUS / 'policy.rego'),
                     str(CORPUS / 'data.json')], check=False, cwd=str(CORPUS))
        if build.returncode == 0 and bundle.exists():
            wasm_ok = True
            wasm_digest = hashlib.sha256(bundle.read_bytes()).hexdigest()

    report = dict(
        opa=str(OPA), cedar=cedar_passes[0]['engine'],
        cedar_schema_validation=cedar_passes[0]['policy_schema_validation_errors'],
        cedar_bad_policy_rejected=cedar_passes[0]['bad_policy_rejected_by_validator'],
        cedar_http_parse_fails=bool(cedar_passes[0]['http_parse_failure']),
        opa_capabilities=dict(kept_builtins=kept, forbidden_removed=len(FORBIDDEN_BUILTIN_PREFIXES),
                              capabilities_file=str(capabilities_path),
                              evaluation_policy_accepted=True,
                              http_send_rejected=http_reject.returncode != 0),
        opa_http_reject_error=http_reject.stderr.strip()[-300:] if http_reject.returncode else None,
        determinism=dict(passes=PASSES, cedar=cedar_deterministic, opa=opa_deterministic),
        wasm_bundle=dict(built=wasm_ok, sha256=wasm_digest),
        comparison=comparison,
        all_expectations_matched=matched,
        opa_explain_sample=explanation,
        cedar_matching_policies={case['id']: case['matching_policies']
                                  for case in cedar_passes[0]['cases']},
    )
    path = DEST / 'issue021-report.json'
    path.write_text(json.dumps(report, indent=2))
    summary = dict(
        all_expectations_matched=matched,
        determinism=dict(cedar=cedar_deterministic, opa=opa_deterministic),
        cedar_http_parse_fails=report['cedar_http_parse_fails'],
        opa_http_send_rejected=report['opa_capabilities']['http_send_rejected'],
        cedar_bad_policy_rejected=report['cedar_bad_policy_rejected'],
        wasm_bundle_built=wasm_ok,
        report=str(path))
    print(json.dumps(summary))
    ok = (matched and cedar_deterministic and opa_deterministic
          and report['cedar_http_parse_fails']
          and report['opa_capabilities']['http_send_rejected']
          and report['cedar_bad_policy_rejected']
          and wasm_ok)
    return 0 if ok else 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(f'POLICY ENGINE COMPARISON FAILED: {error!r}', file=sys.stderr)
        sys.exit(1)
