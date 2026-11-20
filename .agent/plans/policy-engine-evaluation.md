# Cedar versus OPA evaluation plan

## Purpose

Implement issue #21 (Research — policy engine gate before any engine ships): an
executable, reproducible comparison of Cedar and OPA over one shared decision corpus
derived from the authority model, plus the resulting ADR. ADR-0003 already prefers
Cedar's embedded Rust engine but forbids shipping any engine before this comparison.
Invariants exercised: INV-001 (the corpus and inputs are untrusted data), INV-004
(explicit authority: the policies encode the manifest capability model), INV-005
(engine exceptions, unknown attributes and unavailable context must deny — fail
closed), INV-011/012 (the same corpus and the same expected decisions for both
engines; nothing an engine accepts silently widens authority), INV-014 (results are
recorded as observed with explicit engine taxonomy differences, not flattened into
"secure").

## Context

Blockers #20 and #6 are closed. `docs/research/landscape.md` (issue #1) lists Cedar
as REUSE candidate and OPA as the alternative to evaluate in #021. The authority
model (#8/#19/#20) provides the semantics the corpus encodes: a workload's exact
capability tuples (operation, resource namespace/owner/name, constraint limit). The
repo has a separate-crate precedent (`tests/kvm/vsock-guest`) for code outside the
trusted workspace: the Cedar evaluator lives at `tests/research/cedar-eval/` with its
own lockfile and is never linked into the `sovereign` core.

## Decisions

- Versions pinned and verified: `cedar-policy` 4.15.0 (separate crate lockfile) and
  OPA v1.22.4 (binary downloaded per platform). Unlike the PHP pin, OPA publishes
  per-asset `.sha256` checksums at release, so the pin is verified against the
  upstream-published value, not only a self-recorded digest.
- The corpus is one JSON document of cases with per-case expected **final** decision
  (`allow`/`deny`) plus engine-agnostic request data. Both engines must produce the
  same final decision for every case; the harness additionally records the
  engine-observed classification (Cedar: allow/deny/error-with-kind; OPA:
  allow/deny/undefined) because the error TAXONOMY differs and hiding it would
  overstate equivalence (INV-014).
- Fail closed (INV-005): engine exceptions, unknown attributes, unavailable context
  and schema violations map to `deny` in the final comparison; a mapping failure
  itself fails the harness. Rego's silent `undefined`/type-mismatch denials versus
  Cedar's explicit errors are recorded per case, not erased.
- Forbidden IO is enforced executably: the harness generates a restricted OPA
  capabilities file from `opa capabilities --current` minus network/builtin hazard
  namespaces; `opa check` must accept the evaluation policy and must REJECT a policy
  using `http.send`. Cedar cannot express an IO call at all: a `http.send` policy
  must fail to parse.
- Determinism: three full passes per engine must be byte-identical in decisions.
- Explainability: Cedar's diagnostics (matching policy ids per decision) are captured
  per case; one OPA `--explain full` trace sample is retained. Both are recorded as
  samples, not proofs.
- Rust embedding: Cedar is evaluated **in-process** by the `cedar-eval` crate (the
  executable evidence of embedding). OPA has no native Rust embedding: the
  subprocess path is measured here, and the WASM bundle path is built
  (`opa build -t wasm/rego`) with size/digest recorded; loading it in Rust would
  require a WASM runtime dependency and is recorded UNKNOWN, not measured.
- Analysis: Cedar policy-to-schema validation runs executably (including a
  deliberately schema-violating policy that must fail). Decidability of Cedar and
  its absence for general Rego are cited from upstream documentation as DECLARED
  properties, never reported as tested here.
- The ADR (`docs/adr/0006-policy-engine.md`) records the recommendation from the
  measured results. Nothing ships: no engine enters the gateway or the trusted core
  in this issue.
- CI gains a `policy-engines` job so the comparison is reproducible: pinned OPA
  download, cedar-eval build, harness run, report artifact. The separate crate is
  fmt/Clippy-clean, mirroring the vsock-fixture handling.

## Progress

Branched `issue-21-policy-engine-evaluation` from `origin/main` at `c086f8f`. Read the
issue, ADR-0003, the research landscape, the vsock-fixture crate precedent and upstream
version/checksum APIs. Implemented: the 15-case shared corpus (Cedar policy + typed
JSON schema + entities, equivalent Rego policy + data), the in-process Cedar evaluator
crate `tests/research/cedar-eval/` (own lockfile, outside the trusted workspace), the
double-verified OPA pin (`prepare_policy_eval.py`), the comparison harness
(`compare_policy_engines.py`: corpus runs, three determinism passes per engine,
fail-closed mapping, restricted-capabilities generation and enforcement, explainability
samples, WASM bundle build, strict exit code), the CI `policy-engines` job, research
crate lint in `check.sh`/CI, `docs/evidence/021.md`, ADR-0006 (Cedar selected, OPA
obligations documented), the ADR-0003 follow-up note, the verification row and
`NEXT.md`. Local run: 15/15 identical final decisions, deterministic, all enforcement
gates pass, harness exit 0.

## Discoveries

The decisive divergence: **Rego silently ignores context attributes it does not query**
— the first run returned `allow` for a request with an unknown `backdoor` attribute,
while Cedar's schema structurally rejects the context as an error. The corpus policy now
enforces the closed shape explicitly; the obligation asymmetry is recorded in the
evidence and drove ADR-0006. Also measured: Cedar 4.x policies reference actions as
`Action::"id"` under the empty schema namespace (the `Namespace::"id"` form is rejected
at parse); OPA 1.x removed `//` comments (only `#`); OPA capabilities files list
builtins as an array; `opa build -t wasm` (not `wasm/rego`) produces the bundle; OPA
publishes per-asset sha256 checksums, so the pin is verified against two sources.

From the review hardening: the first harness draft could report green on an empty
corpus and folded engine errors on deny-expected cases into agreement — both closed
with corpus-count, id-set-equality and per-case taxonomy exit gates (each case now
declares its expected per-engine classification, so an engine crash or silent
reclassification fails the suite). The OPA undefined arm was dead code under
`default allow := false` and is now exercised once by querying a default-less rule. The
`uuid.,` filter entry was dead and is fixed (141/206 kept, 65 removed — the evidence's
earlier 54/152 count was wrong). The restricted capabilities file is now enforced at
eval time as well as check time, and the http.send rejection is asserted causally
(parses under default capabilities, rejected only under the restricted file, stderr
naming the builtin). Cedar evaluation runs under `--locked` with the version resolved
from the lockfile, and matching-policy diagnostics use the declared `@id` names
(`create-payment`, `read-payment`). The cedar-eval lockfile now has its own cargo-deny
config; the first scan surfaced an unmaintained-upstream chrono advisory (transitive
via cedar-policy) and four permissive-license exceptions, all recorded with rationale.

## Implementation Plan

1. Corpus `tests/research/policy-corpus/`: `cases.json` (~15 cases: allows at
   boundaries, policy denials, fail-closed error inputs), `policy.cedar`,
   `schema.cedarschema`, `policy.rego`, deliberately-invalid `bad.cedar`,
   forbidden-IO `http.cedar`/`http.rego`.
2. `tests/research/cedar-eval/`: separate crate; validates policy against schema,
   evaluates every case in-process, maps errors to deny, emits per-case
   classifications and diagnostics.
3. `scripts/research/prepare_policy_eval.py` (pinned OPA download with upstream
   checksum verification) and `scripts/research/compare_policy_engines.py`
   (corpus run, determinism passes, capabilities enforcement, schema validation,
   explainability samples, WASM bundle build, report, strict exit code).
4. CI `policy-engines` job + fmt/Clippy for the separate crate in check/lint;
   verification.md row; `docs/evidence/021.md`; `docs/adr/0006-policy-engine.md`;
   `NEXT.md`.

## Verification

`./scripts/check.sh` must pass (including the new crate's fmt/Clippy on Linux), and
the harness must pass locally and in CI with zero expectation mismatches. Any
engine accepting a case the other denies, any nondeterminism, or any fail-closed
mapping failure exits nonzero. No KVM or hardware prerequisite is claimed.

## Security Impact

Research only: no engine enters the gateway, the trusted core or any runtime path.
The evaluation code itself is untrusted-adjacent tooling and stays outside the
workspace dependency graph.

## Rollback

Revert the commit; no persistent state or runtime authority exists. The downloaded
OPA binary lives under `target/` and is disposable.

## Outcome

Executed locally and in CI (run 44681545927, all checks green including the new
policy-engines job). ADR-0006 selects Cedar and documents OPA's integration
obligations; no engine ships in this issue. PR [#108](https://github.com/NehharShah/soverign-deployment-stack/pull/108)
awaits user review and squash merge; keep issue #21 open until then.
