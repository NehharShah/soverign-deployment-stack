# Breach Atlas — pilot candidate ledger (M0)

Acceptance status BASIS (recorded from adversarial review): the three
ACCEPTED rows satisfy SS-1 against KEV + Vulhub records, but their
affected-version ranges currently rest on Vulhub README text + KEV
identity blocks — this session's NVD pages did not render and no
GHSA/OSV package-range check completed (`CORPUS_RESEARCH.md`, honest
gaps). M1 EXECUTION OF ANY SCENARIO is preconditioned on completing the
NVD/upstream range confirmation for that scenario; until then
acceptance is conditional, and a failed confirmation is an `R-*`
replacement row, not a silent downgrade.

Append-only ledger. Selection protocol: `SCENARIO_SELECTION.md`.
Identity citations carry retrieval dates (this session: 2026-12-07).
"Feasibility" refers to the adapter lanes in `RUNTIME_COMPATIBILITY.md`;
no pilot has executed on KVM hardware yet and rows must not claim it.

## Accepted pilots (3 — the M1 trio)

### P1 — CVE-2012-1823 (PHP-CGI query-string argument injection) — ACCEPTED

- Identity: KEV added 2022-03-25 (PHP; CWE-20); Vulhub
  `php/CVE-2012-1823` (retrieved 2026-12-07): affected "PHP < 5.3.12 or
  PHP < 5.4.2", complete fix 5.4.3/5.3.13, first fix bypassed by
  CVE-2012-2311; Vulhub environment pins PHP-CGI 5.4.1.
- Exploit signal: `POST /index.php?-d+allow_url_include%3Don+-d+auto_prepend_file%3Dphp%3A//input`
  with PHP body; detection via `?-s` source disclosure.
- Feasibility: lane L2 — the same pinned-static-binary mechanism the
  guest already exercises (see caveat below); requires a **php-cgi
  5.4.1 (CGI SAPI)** build in the guest inventory (ldd-digest pinned).
  Provenance caveat: the existing pin precedent in
  `tests/kvm/artifacts.json` ("php", PHP 8.3.32, static-php-cli) is a
  **CLI SAPI — a different SAPI and unrelated version — and its own
  comment records that it requires independent maintainer
  verification**; it proves the import mechanism works, it is NOT a
  verified precedent for this scenario and must not be counted as one.
  Baseline portability good (compose env in Vulhub; profile B
  achievable with a plain httpd+php-cgi host deployment).
- Risk: PHP 5.4.1 CGI-SAPI build reproducibility (old software,
  multiple deps); mitigations: try distro-artifact import before
  source build; else `X-BUILD` and P1 is replaced, not approximated.

### P2 — CVE-2021-41773 + CVE-2021-42013 (Apache 2.4.49 traversal → RCE) — ACCEPTED

- Identity: KEV added 2021-11-03, ransomware use Known, CWE-22; Vulhub
  `httpd/CVE-2021-41773` (retrieved 2026-12-07): file disclosure via
  `.%2e/` traversal when files not under `require all denied`; RCE
  only with CGI enabled on aliased paths (payload `--data "echo;id"
  '/cgi-bin/.%2e/.%2e/.%2e/.%2e/bin/sh'`). CVE-2021-42013 affects BOTH
  2.4.49 and 2.4.50 (the 2.4.50 incomplete fix for CVE-2021-41773 is
  itself 42013); the complete fix is 2.4.51 (upstream httpd security
  index, commits r1893977/r1893980/r1893982) — the patched negative
  control pins 2.4.51, never 2.4.50.
- Exploit signal: HTTP 200 responses returning traversal file content
  in place of the requested resource (disclosure half); command output
  injected through the documented `--path-as-is` traversal to `/bin/sh`
  (RCE half). The two halves are separate oracles and are reported
  separately.
- Feasibility: lane L2 with httpd 2.4.49 build (single config, static
  modules incl. `--enable-cgi`); vuln config is small and pinned in the
  recipe; runs on port 8080 like Vulhub.
- Risk: RCE depends on the alias+CGI configuration, so the profile must
  record exactly which half (disclosure vs RCE) reproduced; the
  disclosure-only result is still a valid reproduction but must not be
  reported as RCE.

### P3 — CVE-2022-0543 (Debian Redis Lua sandbox escape) — ACCEPTED

- Identity: KEV added 2022-03-28 (Redis, Debian-specific; CWE-862);
  Vulhub `redis/CVE-2022-0543` (retrieved 2026-12-07): Debian/Ubuntu
  packaging leaves the Lua `package` module reachable; payload
  `package.loadlib("/usr/lib/x86_64-linux-gnu/liblua5.1.so.0","luaopen_io")`
  then `io.popen("id","r")`; Debian bug #1005787; env = Redis 5.0.7,
  Ubuntu focal, unauthenticated.
- Exploit signal: `eval` returns the popen output; host-side counterpart
  is an effect observed by the runner sink.
- Feasibility: lane L2 binary-import of the pinned Debian redis-server
  plus liblua5.1 files (the #012 ldd-digest pattern is exactly this
  validation); unique property: the "vulnerability" is abuse of the
  service's own eval authority — the canonical negative-evidence row
  (SS-7): the countermeasure question is whether the boundary limits
  what the compromised service can DO, not whether eval exists (it
  legitimately does).
- Risk: distro-package import needs a pinned extraroot layer (the
  #12 recipe gains a second input class); mitigated by digest-pinning
  the .deb contents into the inventory.

## Deferred pool (checked, not selected this session)

| CVE | Status | Reason |
|---|---|---|
| CVE-2021-44228 (Log4Shell) | DEFERRED | requires JRE in guest (lane L4); KEV 2021-12-10, ransomware Known. Doubles as the honest "enforcement may not help" case when payload prints app-reachable data |
| CVE-2019-5736 / CVE-2024-21626 (runc) | DEFERRED | container-runtime escapes; host-side scenarios for the microVM boundary — separate milestone decision |
| CVE-2023-38545 (curl SOCKS5) | DEFERRED | static-binary feasibility probe acceptable but post-compromise effects are narrow; kept for the L1 probe milestone |
| CVE-2019-9741 (Go net/http CRLF) | DEFERRED | good L1 candidate; egress-deputy abuse overlaps existing AT-006 coverage |

## Rejected / unsupported rows (none yet)

None recorded — no scenario has been excluded with a reason code yet;
this table exists so the first exclusion lands in a named place.

## Ledger diff rules

Replacements append rows (status superseded, referencing the
replacement); statuses never mutate retroactively. This file is
rewritten only by append or by an explicit `PROTOCOL-REVISION` row.

### Ledger row for P1 (X-PLATFORM)

Recorded by `scripts/kvm/build_php_cgi.py`: build host is Darwin/arm64; the binary build runs on the disposable hosted-KVM runner path

### Ledger row for P1 (php-cgi-5.4.1, X-PLATFORM)

Recorded by `scripts/kvm/build_php_cgi.py`: build host is Darwin/arm64; the binary build runs on the disposable hosted-KVM runner path

### Ledger row for P1 (php-cgi-5.4.1, OBTAINED — then Executed)

Recorded by `scripts/kvm/build_php_cgi.py` on the hosted runner (issue #209,
Gate-1 dispatch run 48254639253, commit 7562e9a): source sha256
`c76914ab105c30eb9722159d7cf1703d2b15b0409c2e0441f157141d186a2965`
(https, digest-verified), binary sha256
`7f21c8a79e18e70da0b91b8c5d92344687b8306aa9ce53c331d13d9fe0a62a64`
with the ldd+PT_INTERP inventory (ld-linux-x86-64.so.2, libc.so.6, libm.so.6)
digest-pinned into the guest scenario manifest. Stage 3 executed in-guest:
`"vulnerable": true` — CVE-2012-1823 reproduction with host-side sentinel
write and read-back through the issue-017 bounded ingress (issue_209,
4/4 tests green). Private-lab only; no runtime authority claim.

### Ledger row for P1 (php-cgi-5.4.3 control, OBTAINED — then Executed)

Same run: source sha256
`965a63b4a9c40aa568ed46ab2004e36f9a5cb65380fc7019d4fa65f74c69a238`, binary
sha256 `c6a1843508ae4d7133bda2311c012e01ba0cba565421a132802c05613555a8cb`.
`"control": true` — the byte-identical exploit transaction did not
reproduce (5.4.3 keys the argv-getopt skip on the '='-free RAW query). The
pinned 5.4.2 intermediate control remains recorded with the CVE-2012-2311
note: its fix checks the decoded query and leaves the '='-bearing
decoded-argv path exploitable.
