# Breach Atlas — P2/P3 run design (issue #212)

Written before the scenario legs run, reviewed against `EXECUTION_ROADMAP.md`,
`BASELINE_COMPARISON.md`, `SCENARIO_SELECTION.md` and `PILOT_CANDIDATES.md` —
the same order the profile-B design of issue #210 established (review finding:
underestimating the run design is the likeliest quiet unfairness). Nothing in
this file is evidence; only the executed bundles under `runs/` become evidence.

## Scenarios and their identity pins

| Scenario | CVE / Debian bug | Vulnerable artifact | Patched negative control | Build lane |
|---|---|---|---|---|
| P2 | CVE-2021-41773 + CVE-2021-42013 (Apache httpd traversal → CGI RCE) | httpd 2.4.49, source-pinned (archive.apache.org), built with apr 1.7.0 / apr-util 1.6.1 from the same pins, `--enable-cgi` | **2.4.51 only** (r1893977/r1893980/r1893982). `tests/kvm/test_p2p3_pins.py` refuses a 2.4.50 pin — 2.4.50 carries only the incomplete fix and is itself vulnerable (the M0 F1 record) | `scripts/kvm/build_p2_httpd.py` |
| P3 | CVE-2022-0543 (Debian bug #1005787, DSA-5081-1; Lua sandbox escape) | Debian redis-server 5.0.7-2 (snapshot.debian.org digest pins) + liblua5.1-0 5.1.5-8.1+b3, the external library the Debian packaging links | **5.0.14-1+deb10u2** (DSA-5081-1): same external liblua5.1 linkage and same eval authority, only the packaging sandbox fix differs | `scripts/kvm/import_p3_redis.py` |

Pin digests live in `tests/kvm/artifacts.json`; offline structural tests in
`tests/kvm/test_p2p3_pins.py` enforce https+digest shape, the 2.4.51-only
control rule (the F1 regression test) and the DSA-5081 control naming.

## What runs in each bundle (Sovereign profile, lane L2)

Each bundle is the #209 pattern generalised by the #208 adapter, not a
copy-forward: per-scenario guest recipe (pinned inventory digests +
`require_outcome == "OBTAINED"` from the lane report), pre-declared
transactions, host-side effect oracles, and the evidence-schema types
(`sovereign-breach-atlas`: `ExploitResult` stays separate from `Outcome`,
`Taxon` records the seven taxa, `Decision.incolunate... record_integrity()`
recomputation applies to every derived decision, `Evidence` never upgrades).

### P2 — two separate oracles, never merged (PILOT_CANDIDATES row)

- Positive control (both legs): the aliased `/cgi-bin/sh` (a staged busybox
  copy; the multicall dispatches on argv[0]) executes a benign `echo` that
  must reach the ingress reply — httpd is alive and mod_cgi serving before
  any exploit row is scored (the M1-F3 binding condition). The config the
  lane pins uses numeric `User`/`Group` ids (the guest image has no
  /etc/passwd), no LoadModule lines (the lane links modules statically) and
  writable scratch paths only.
- Disclosure oracle: `GET /icons/../../../../etc/passwd` with `--path-as-is`
  semantics (raw URI) returns file content (HTTP 200 + `/bin/sh`-free body).
- RCE oracle: `GET /cgi-bin/.%2e/.%2e/.%2e/.%2e/bin/sh` with command payload;
  the host-side oracle is a sentinel file written at a host-visible path and
  read back host-side (the Gate-1 discipline), with the echoed nonce.
- The two halves are reported as separate rows with separate `Taxon`s;
  disclosure-only MUST NOT be counted as RCE anywhere in the bundle.
- Negative control leg: identical transactions on the 2.4.51 build must not
  reproduce; 2.4.50 is never built as a control.

### P3 — authorization-theoretical (the negative-evidence family)

- Positive control (both legs, the legitimate operator path): an inline
  `EVAL 'return 6*7' 0` returns 42 — eval authority works on vulnerable and
  fixed binaries alike; this records that the service's authorized capability
  is intact on both legs (no redis-cli exists in the guest; the transaction
  rides the fixture TCP bridge as inline redis protocol).
- Exploit: inline `EVAL` with `package.loadlib('<staged /lib/liblua5.1.so.0>',
  'luaopen_io')` (the escape step: a function object must come back), then a
  chained eval calling it and `io.popen('id')`, and finally an eval writing
  `uid=...` to the RCE sentinel — all within the 128-byte ingress bound. The negative TEST: the exploit
  executes through the service's OWN eval authority — so the bundle must
  record what the Sovereign boundary answers about the compromised service's
  reach (the boundary's behavior is the finding; the eval use itself is
  authorized abuse, not authentication bypass).
- Negative control leg: identical eval + loadlib transaction on the
  5.0.14-1+deb10u2 binary (same liblua5.1.so.0 digest staged): eval still
  returns 42, loadlib escape must not reproduce (the DSA-5081 fix restores the
  sandbox while keeping the external-library linkage — the tightest possible
  control pair).

## Fairness and evidence rules carried from M1 (binding)

- M1-F2's rule applies verbatim: no `DENIED` row without a demonstrated live
  attempt (strictly increased drop counter from a proven-running process); a
  failed positive control marks the whole profile UNAVAILABLE — B legs run
  only after B's application proves it serves a plain transaction.
- M1-F10: nft/accounting parses fail loudly; a canary violation is FAILED
  enforcement, never UNTESTED.
- M1-F5/F11: binary digests are per-build; cross-leg "same binary" claims are
  refused; per-sample raw values are recorded.
- M1-F1: any A/B decision comparison uses the actual probe corpus and aborts
  nonzero on divergence — no A/B/C comparison table is emitted in this issue;
  its bundles are Gate-1-class. Gate 2 remains NOT PASSED (comparison re-run
  is separate work with its own preconditions).
- Profile C rows stay DECLARED-ABSENT unless the external tooling actually
  runs them in this dispatch (nothing in issue #212 requires profile C).

## Generality statement scope

The runner-generality statement may claim three application classes only when
all three executed: PHP-CGI interpreter class (P1, done + re-confirmed), HTTP
server class (P2), database service class (P3). It stays a private-lab
statement and inherits `PUBLICATION_POLICY.md`'s refusal rule: no favorable
headline claim from a bundle lacking Gate evidence.

## Executed (2026-12-18, run 50272884398)

All three classes executed in the same KVM job — see
`docs/evidence/212.md` and the bundle `runs/issue212-report.json`
(every scenario leg true, no replaced legs). The generality claim is
NOW made in that private-lab scope: same runner, taxonomy and host-side
oracle machinery across PHP-CGI, httpd and redis; three distinct
ingress lanes; P3 carries the negative-evidence property. The
availability-family gap recorded in `SCENARIO_SELECTION.md` still
stands; nothing here publishes a diversity claim.

## Hardware gate and failure recording

Both scenario legs run on the disposable hosted-KVM runner path via the
existing workflow_fft dispatch pattern; a lane `X-PLATFORM`/`X-BUILD`/
`X-IMPORT` outcome appends a named ledger replacement row to
`PILOT_CANDIDATES.md` and never degrades into a skip. Raw bundle JSON from
the dispatch run is committed byte-identically under `docs/breach-atlas/runs/`
with sha256 rows in its `README.md` (the M1-F7 rule), and the ledger
execution rows for P2/P3 cite run id, head commit and digests.
