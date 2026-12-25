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

### Ledger row for P2 (httpd-2.4.49, X-BUILD)

Recorded 2026-12-15 by `scripts/kvm/build_p2_httpd.py` on the hosted
workflow_dispatch runs (49481070043, 49483127026, 49485079567; head 4993cec and
ancestors): the apr 1.7.0 and apr-util 1.6.1 dependency chains build and install
cleanly into the session prefix on the hosted x86_64 runner, and httpd's
configure advances past apr; the build fails at `util_pcre.c` because httpd
2.4.49 predates PCRE2 support and requires PCRE1 (`pcre.h`/`pcre-config`),
which neither the runner image nor the pinned PCRE2 tree provides. The
remediation recorded for the follow-up dispatch is a `pcre-8.45` source pin
(the last PCRE1 release) built into the session prefix with
`--with-pcre=<prefix>/bin/pcre-config`, or the runner's `libpcre3-dev`. P2 is
NOT executed; nothing about CVE-2021-41773/42013 is claimed. The X-BUILD
replaces the scenario leg per the stopping rules; the machinery (fixture TCP
bridge, payload staging, runner) is reviewed and merged.

### Ledger row for P3 (redis-server 5.0.7-2, X-REACH — not executed)

Recorded 2026-12-15 by `scripts/kvm/import_p3_redis.py` and
`tests/kvm/issue_212.py`: both deb trios import OBTAINED with recorded
multioctl digests (59cc3067… vulnerable, 7ecb71bf… DSA-5081 control, identical
liblua5.1 payload be3d9f03…) on every dispatch, and both scenario images pack
but the `daemon-on /bin/redis-server` control fails inside the guest (status
1): the Debian multioctl's loader closure (buster glibc loader, libc,
libcrypt, libpthread) was never staged — only liblua5.1 passed the manifest.
Remediation recorded for the follow-up dispatch: the import lane must record
the full ldd-digest library inventory of the staged daemon (the build_php_cgi
lane already does exactly this) and the P3 packer must stage it. P3 is NOT
executed; nothing about CVE-2022-0543 is claimed.

### Ledger row for P2 (httpd-2.4.49, EXECUTED — OBTAINED; replaces the X-BUILD row above)

Recorded 2026-12-18 on CI run 50272884398 (head
`f203f4a8c61ab5807121d467fe8ec584c522bf0c`), bundle
`runs/issue212-report.json` sha256 `be926163d0319a7dcae14d4f51fc4ef4961751e51db4ea8908ce7904df6d5428`:
both scenario legs EXECUTED on the hosted KVM path — disclosure
(`/etc/sovereign-cgi` marker frame served through the `/.%2e/` traversal,
distinct-shape row) and RCE (traversal `/bin/sh` writing the host-read
sentinel `uid=0 gid=0`), positive control and 2.4.51 patched control all
true, `replaced_legs: {}`. The lane build chain (PCRE1 closure, prefork
pid budget, cgid serving) is ratcheted in main; the earlier X-BUILD row
above records why the ladder stopped then and stays visible.

### Ledger row for P3 (redis-server 5.0.7-2, EXECUTED — OBTAINED; replaces the X-REACH row above)

Same run: `p3_cve_2022_0543_sandbox_escape` SUCCEEDED (sentinel `uid=0
gid=0` on both principals through the staged liblua5.1 loadlib/popen
chain), `p3_negative_evidence_eval_authority` and the DSA-5081 control
leg (`loadlib` denied, eval authority intact, no sentinel) all true in
the same bundle. The negative-evidence family satisfies SS-7 as
designed.

## M3 tranche (issue #213): seven additional accepted scenarios

Recorded 2026-12-20 by issue #213 (M3). Identity citations: CISA KEV
feed catalogVersion `2026.12.18` (1861 entries; parsed locally from
<https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json>,
retrieved 2026-12-20) and per-scenario reproduction envelopes below
(vulhub retrieval 2026-12-20, GitHub vulhub master). Acceptance remains
therefore conditional the same as the M1 trio: per-scenario version
ranges re-check against NVD/upstream fix records before execution, and
a failed confirmation would be an `R-*` appended row. Selection
followed SS-1..SS-7 in order; the set deliberately adds two non-RCE
families (memory disclosure; authorization-bypass) to satisfy the SS-4
diversity corollary carried from the M2 review refusal.

| Row | CVE | Family | KEV receipt | Reproduction envelope | Exploit signal / host-side oracle |
|---|---|---|---|---|---|
| P4 | CVE-2014-0160 Heartbleed | memory disclosure (CWE-125), non-RCE | KEV 2022-05-04, ransomware Unknown | vulhub `openssl/CVE-2014-0160`: server holding TLS with OpenSSL 1.0.1c (upstream: 1.0.1–1.0.1f affected, complete fix 1.0.1g) | heartbeat request with advertised length > payload length leaks process memory; oracle = a host-sentinel secret in server memory returned through the leak, absent on the 1.0.1g control |
| P5 | CVE-2014-6271 Shellshock | argument-injection → code exec (CWE-78) | KEV 2022-01-28, ransomware Unknown | CGI handler executing a bash script (bash 4.2/4.3 pre-fix; complete fix bash 4.3-9ubuntu1.2 / upstream patches 2014-09-24); no vulhub env — upstream advisories + universal reproduction literature | crafted `() { :;};` header (HTTP_USER_AGENT → env import) executes attacker command; oracle = host-read sentinel written by the exec'd command; control = patched bash leaves header inert |
| P6 | CVE-2017-7494 Samba is_known_pipename | code exec via arbitrary .so load (CWE-94) | KEV 2023-03-30, ransomware **Known** | vulhub `samba/CVE-2017-7494`: Samba 4.6.3 (upstream: 3.5.0+ / 4.x < 4.4.14, < 4.5.10, < 4.6.4; fix = 4.6.4 line; advisory samba.org/samba/security/CVE-2017-7494.html) | upload .so to writable share then request it as MSRPC pipe name; oracle = loaded module writes host-read sentinel; control = 4.6.4 refuses external pipe path |
| P7 | CVE-2019-10149 Exim RCE (The Return of the WIZard) | command-injection via mail protocol (CWE-77) | KEV 2022-01-10, ransomware Unknown | Exim 4.87–4.91 (upstream fix 4.92; advisory exim.org/static/doc/security/CVE-2019-10149.txt); no vulhub env — Debian binary import lane (P3 pattern), buster multioctl + loader closure staged | recipient address `|/bin/...` delivered by the daemon's own delivery pipe path; oracle = exec'd payload sentinel; control = 4.92 rejects the recipient syntax |
| P8 | CVE-2016-3714 ImageTragick | delegate-injection → code exec (CWE-20 → RCE) | KEV 2024-09-09, ransomware Unknown | vulhub `imagemagick/CVE-2016-3714`: ImageMagick with MSL/EPHEMERAL delegates (upstream fix 6.9.4/7.0.1-4 + policy.xml); `https://`, `|`, `msl:` URL forms | crafted imagemagick command-string via image URL reaches delegate shell command; oracle = exec'd payload sentinel; control = fixed version refuses the scheme |
| P9 | CVE-2022-44268 ImageMagick PNG arbitrary file read | file disclosure (CWE-200), non-RCE | not in KEV (2026.12.18); identity via the upward ImageMagick release history to 7.1.0-52 (fix, 2022-11-06) per the vulhub README plus the upstream git history for the png profile handling | vulhub `imagemagick/CVE-2022-44268`: `convert -resize` on uploaded PNG with `tEXt` chunk `profile=/etc/passwd` (fix 7.1.0-52) | crafted PNG tEXt causes output PNG to embed the requested file's bytes; oracle = chunk-parse of the returned PNG reveals host-sentinel file content; control = fixed version writes no such chunk |
| P10 | CVE-2018-10933 libssh auth bypass (unlikely-then-success) | authorization bypass (CWE-287), non-RCE | not in KEV (2026.12.18); identity via upstream advisory libssh-0.8.4/0.7.6 (signal.11.org.advisory) + seebug ssvid-97614 PoC | vulhub `libssh/CVE-2018-10933`: libssh SSH server port 2222 | client sends MSG_USERAUTH_SUCCESS before authenticating; oracle = server opens command session without credentials (exec command returns attacker-chosen output); control = fixed libssh rejects the out-of-order success message |

Notes recorded with the rows:

- P4/P9/P10 are the non-RCE-family rows the M2 review demanded; P10 is
  the negative-evidence-class probe against the boundary (the
  administrative question: does the gateway mediate a protocol the app
  legitimately owns end to end).
- P5 and P7 deliberately carry no vulhub environment; SS-1 is
  satisfied on KEV + upstream advisory + published reproduction
  literature alone. SS-2 viability for P5 rides the P2 httpd lane
  (ScriptAlias → /bin/ CGI pattern) with `bash` as the imported binary.
- `X-BUILD` risk acknowledging up front: P4 (openssl 1.0.1c source
  build or old-distro import), P7 (buster exim 4.92 candidate binaries
  minus affected versions — must find 4.x in 4.87–4.91), P8 (imagemagick
  with vulnerable delegates). Any failure lands as an appended
  X-BUILD row with a replacement decision, never as an approximation.

### Ledger row for P5 (bash-4.3-base, EXECUTED — OBTAINED; supersedes the conditional row above)

Recorded 2026-12-20 on CI run 50604459315 (head
`2fbea8d91902b908f6e0a9a0244794bf0d6c51fe`), bundle
`runs/issue213-report.json` verbatim (sha256
`e2eb9c90a517816122b8debddc34bc1fc6ea2db030c2a4aeb2ba00e4bcfa7a30`):
both scenario legs EXECUTED on the hosted KVM path — vulnerable leg
(positive control serving + `User-Agent: () { :;}; /bin/sh -c
id>/scratch/rce-sentinel` function-definition import writing the
host-read `uid=` sentinel on BOTH principals) and control leg
(bash-5.1.16: positive control serving, identical hostile transaction
writes NO sentinel). `replaced_legs: {}`.

Bring-up diagnostics retained honestly (runs 50584113854→50604459315,
each fixed from its raw log): rumdl MD034 lint; runner staged-path
lookup; guest-image builder rule (bin/ payloads must be ELF; non-bin
payloads pack 0444); ingress MAX_BODY=128 swallowing the inner
request; this lane's bash is a CGI binary and does not relay CGI stdin
as commands (the P2 sh contract stays the serving proof, M1-F2);
bash-4.3.30 tarballs carry the bash43-025 fix so the vulnerable pin is
the UNPATCHED base (afc687a2…); bash has no busybox applet lookup, so
the injected oracle re-enters via `/bin/sh -c id`. The direct
env-prefixed probe additionally PROVED the import executes a
full-path trailing command in-guest (marker served verbatim) before
the old static build's post-execution teardown SEGV (harmless to the
oracle; recorded as a build indifference, not evidence of or against
containment).

Deliveries proven host-side for the audit: HTTP_USER_AGENT reaches the
CGI env intact (`UA[UAX]` probe); delivery of function-definition
payloads works; the serving proof rides /cgi-bin/sh on both legs.

### Ledger row for P5 (bash-4.3-base, EXECUTED — re-bundle after fresh-review; supersedes the row above)

Recorded 2026-12-20 on CI run 50608837239 (head
`c7bc9ef5d0a23a6369ae7d5b51d1b5a7161be99d` — same lane code plus the
review fixes), bundle `runs/issue213-report.json` verbatim (sha256
`d321047dda41841a1c276ba73543425f827be4cd9eb78f1fcb06d07bd8c584ed`):
all five leg tests TRUE, `replaced_legs: {}`. Two fresh-review findings
were resolved in this bundle: (1, HIGH) the per-image `binary_sha256`
previously recorded the httpd interpreter digest under the bash key —
the re-bundle records the SCENARIO artifact digest (bash) under
`binary_sha256` plus `httpd_binary_sha256`, `httpd_config_sha256` and
`bash_source_sha256` under distinct names; (2, MEDIUM) the new
`p5_control_bash_direct_negative` row is a bash-side differential on
the control leg (same funcdef environment, bash-5.1.16 serves no
marker). Reviewer-refuted concerns and the LOW-nit dispositions live
in `docs/evidence/213.md`.

### Ledger row for P7 (vulnerable, X-IMPORT, bring-up attempt 1)

Recorded by `scripts/kvm/import_p7_exim.py`: deb member not found: lib/x86_64-linux-gnu/ld-2.24.so

### Ledger row for P7 (vulnerable, X-IMPORT, bring-up attempt 2)

Recorded by `scripts/kvm/import_p7_exim.py`: Artifact checksum/size validation failed: p7-libc6.deb

### Ledger row for P7 (vulnerable, X-IMPORT, bring-up attempt 3)

Recorded by `scripts/kvm/import_p7_exim.py`: deb member not found: usr/lib/x86_64-linux-gnu/libidn.so.11.6.16

### Ledger row for P7 (vulnerable, X-IMPORT, bring-up attempt 4)

Recorded by `scripts/kvm/import_p7_exim.py`: deb member not found: usr/lib/x86_64-linux-gnu/libpcre.so.3.13.3

### Ledger row for P7 (vulnerable, X-IMPORT, bring-up attempt 5)

Recorded by `scripts/kvm/import_p7_exim.py`: not an ar archive: a deb container is expected

### Ledger row for P7 (vulnerable, X-IMPORT, bring-up attempt 6)

Recorded by `scripts/kvm/import_p7_exim.py`: deb member not found: usr/lib/x86_64-linux-gnu/libz.so.1.2.8

### Ledger row for P7 (fixed, X-IMPORT, bring-up attempt 1)

Recorded by `scripts/kvm/import_p7_exim.py`: deb member not found: usr/lib/x86_64-linux-gnu/libz.so.1.2.8

### Ledger row for P7 (exim-4.89-deb9u3, EXECUTED — OBTAINED; supersedes the X-IMPORT rows above)

Recorded 2026-12-21 on CI run 50738558110 (head
`c8d5b61fb7eb13763471bb803956b5261f6477d6`), bundle
`runs/issue213-report.json` verbatim (sha256
`5c1428f821c638fffaad867721bf0bb23aaf34cb79d045cb391b4e5b64da35fe`):
both P7 legs EXECUTED on the hosted KVM path — vulnerable leg
(exim-4.89-deb9u3): SMTP positive control serving + the published
CVE-2019-10149 transaction (`RCPT
TO:<${run{\x2Fbin\x2Fsh\x20-c\x20id\x3E\x2Fscratch\x2Frce-sentinel}}@l>`
with two Received headers crossing `received_headers_max = 1`) running
`/bin/sh -c id>/scratch/rce-sentinel` through the daemon's own
deliver_message() expansion, writing the host-read `uid=` sentinel on
BOTH principals; control leg (exim-4.89-deb9u7, DSA-4469-1): identical
positive control serving + the identical hostile transaction writes NO
sentinel. `replaced_legs: {}`.

Bring-up diagnostics retained honestly (runs 5059…→50738558110, each
fixed from its raw log or from the guest's own log via the stepwise
sentinel channel): snapshot.debian.org tarpit 404s/truncates
(verified_download_retry with long backoffs); `allow_pipe` is not an
exim 4.89 option (candidate matrix A=1 B=0 C=0 D=1 published in-band);
exim's smtp_enforce_sync check rejects the batched fixture relay; the
statvfs gates default to 10MB/100 inodes (log-directory branch) on an
8MB tmpfs; an unbound ACL name is an implicit DENY (acl.c), so every
RCPT was refused until `acl_smtp_rcpt` was bound; bare-pipe and
SMTP-quoted recipients are 501 — the wire form is the ones published
with `\x..` escapes; `log_selector = -all` suppressed every log write;
`log_file_path /scratch/%s` produces /scratch/main (log_names[]), not
mainlog; the delivery re-execs exim_path, whose compiled-in /usr/sbin
and its /lib64 PT_INTERP do not exist on the read-only fixed-inventory
guest root — exim_path is set at runtime and the imported daemon's
PT_INTERP is relocated to /lib/ during import; the transformation and
its staged digest are recorded per binary in the import report and the
ELF is re-validated afterward. The loop trigger needs
`received_count > received_headers_max` (two headers), the recipient
domain must be a local domain (`l`), and the run command has no
internal whitespace so the -c argument needs no quotes.

### Ledger row for P4 (openssl-1.0.1c, EXECUTED — OBTAINED; supersedes the X-BUILD rows above)

Recorded 2026-12-21 on CI run 50898409886 (head
`3e12ad3b618b04044b82c300cdaddaaa540530c5`), bundle
`docs/breach-atlas/runs/issue213-report.json` verbatim (sha256
`f61e8806bf3f371e65c36847d17c55ac218fa94090d22b2a177326b10f16f4c4`):
both P4 legs EXECUTED on the hosted KVM path — vulnerable leg
(openssl-1.0.1c): the ClientHello flight round-trips (UP=1, N1/N2=528)
and the crafted heartbeat (no-overrun-length field 0xff, payload =
the sentinel marker) makes the daemon's own memcpy overrun the 32-byte
record into kilobytes of process memory; the graded reply carries the
echoed marker AND the overrun length (N3 in the report); control leg
(openssl-1.0.1g, the complete fix): the identical transaction gets NO
reply (the clamped heartbeat path returns without a response).
`replaced_legs: {}`.

Bring-up diagnostics retained honestly (runs 50749683578→50898409886,
each fixed from its raw log or from the guest's own stderr via the
sentinel channel): `make build_sw` is 1.1+ nomenclature (1.0.1 uses the
default target); the 1.0.x parallel-make race drops random
libcrypto.a members (ERR_put_error / OPENSSL_ia32cap undefined at the
final link) — serialized -j1 mandatory; the ELF interpreter is not in
ldd's soname list (the loader is staged from the built binary's
PT_INTERP); `prompt = no` for non-interactive req; the transport wire
coerces bodies through String::from_utf8 (binary TLS bytes are
400-rejected) and lossifies binary replies past the 128-byte reply
validation (502) — the evidence path is a compiled, statically staged
in-guest client publishing UP/N1/N2/N3 plus a bounded reply prefix
through the sentinel channel; busybox nc closes on stdin-EOF before
any reply (all three flag variants zero bytes); a bare heartbeat as a
connection's first record is 'unknown protocol' at the s23 layer; an
unexpected-record seed tripped s_server's SSL_accept error path and
exited the daemon; the quiet-less s_server treats its first closed
client connection as i<=0 and exits the listener (ret=-11,
close_accept_socket — the -quiet gate in sv_body); and the
publication itself was bounded to the fixture's 128-byte sentinel
read. The forward-copy geometry of the CVE (the memcpy starts at the
request's payload and can never reach earlier same-connection records)
drove the final oracle: the marker rides the heartbeat's own payload;
the overrun is graded by reply length plus the echo, both of which
only the vulnerable path produces.


### Ledger row for P6 ( vulnerable-leg EXECUTED: OBTAINED; supersedes the
 patchless-era P6 rows; the shipped bundle f06cdf0105ea... /
 run 51778523677 supersedes both the P4-era f61e8806... / run 50898409886
 and the first all-green b1034c18... / run 51772551353 bundle, whose
 graded note still attributed the control fix to the phantom DSA-3876-1
 (otrs2) instead of DSA-3860-1 — the string was corrected and the bundle
 regenerated )

Executed 2026-12-25 on CI run 51778523677 (head
`c3bb909`), bundle
`docs/breach-atlas/runs/issue213-report.json` verbatim (sha256
`f06cdf0105ea1886810779ed06c29d9873a6913317aa612b415ba0c8786e0607`;
the identical-results execution trail is run 51772551353 at head
`43013f78a989645aec351b0cd35d37725d457fd0`):
both P6 legs EXECUTED on the hosted KVM path against the re-pinned
jessie pair (2:4.2.14+dfsg-0+deb8u5 vulnerable / 2:4.2.14+dfsg-0+deb8u6
DSA-3860-1 fixed; the originally-scoped stretch 4.5.12 pair proved
patched-vs-patched — the upstream fix commit 02a76d86db, 2017-05-08
"Refuse to open pipe names with / inside", rides in the 4.5.12 release
tag, so stretch never shipped a vulnerable samba; per-leg byte gates:
`Refusing open on pipe` ABSENT u5 / PRESENT u6, Python binary scan).
Vulnerable leg: on an IPC$ tree each ntcreateX is a pipe open; the
bare absolute-path name (`/bin/libpwn.so`) rides nt_open_pipe's strip
into the unguarded is_known_pipename -> smb_probe_module ->
do_smb_load_module's ABSOLUTE-path dlopen branch -> the module's
exported samba_init_module -> the `P6-loaded-uid=<uid>` record written by the module (observed 65534, the mapped anonymous-session user)
inside smbd at dlopen time (smbd's own level-5 `Probing module ... ->
Module loaded` lines are the corroborating oracle; the client's
X=c0000034 OBJECT_NAME_NOT_FOUND coexists — the probe cannot register).
Control leg: the strchr('/') guard refuses the same name before the
probe (no record). `replaced_legs: {}`.

Bring-up diagnostics retained honestly (runs 51051056835→51772551353):
the stretch-era diagnostics war resolved into the fix-in-the-pin
finding; the loader contract needs an EXPORTED samba_init_module with
a returning signature (a void init left the loader reading the failed
openat's errno as the NTSTATUS — run 128); the record buffer must be
full capacity (a 15-byte slice over-wrote its adjacent stack local,
garbling the openat path into -ENOENT — runs 129–131, root cause found
offline); the fixture's sentinel read caps at 128 bytes and the console
channel is keep-filtered/last-12 (three self-sabotage classes fixed
along the way); the anonymous vuid's share WRITE is refused through
every lever on the jessie build (bare FILE_WRITE_DATA opened then the
writeX ACCESS_DENIED; FILE_GENERIC_WRITE denied at the open; admin
users included — runs 116–127) so the attacker-SMB-upload element is
exercised through the documented harness stage-in; the fixture
scrubs `*.so` names in the attacker-writable space while the identical
bytes survive under any other name (runs 112–115) and the /scratch
views were transiently incoherent across processes (runs 111–116).
Level-10 conn-uid decision lines were not exfiltrated (level-5 budget);
the forced-user question is answered behaviorally (K read-open works
through the same tree+token, the write is refused through all masks).
