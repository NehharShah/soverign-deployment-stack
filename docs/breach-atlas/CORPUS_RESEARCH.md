# Breach Atlas — vulnerability corpus research (M0)

Primary sources consulted. Every claim in this file carries the source
URL and the retrieval date (2026-12-07 unless stated). This file is the
prior-art review half of the M0 gate; the selection protocol that turns
it into a corpus lives in `SCENARIO_SELECTION.md` and the ledger in
`PILOT_CANDIDATES.md`.

## Source inventory and what each is used for

| Source | Retrieval method | Used for |
|---|---|---|
| CISA Known Exploited Vulnerabilities (KEV) catalog | JSON feed, `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`, catalogVersion `2026.12.07`, 1815 entries, downloaded and parsed locally | Attacker-interest screen on candidates (primary identity block: vendor/product/CWE/dates, ransomware use) |
| NVD | `https://nvd.nist.gov/vuln/detail/<CVE>` | Full identity block and affected CPE ranges; note that the NVD HTML pages did not render through the retrieval client in this session (homepage-only responses), so version ranges in this M0 set come from the Vulhub advisory texts plus upstream fix records, and each scenario must re-verify the NVD block before M1 execution |
| OSV | `https://osv.dev/vulnerability/<CVE>` | Ecosystem cross-links (Debian DSA / Red Hat advisories observed for the PHP candidate) |
| Vulhub | `https://github.com/vulhub/vulhub/tree/master/...` pages per scenario | Reproduction environments, exact payloads, deployment form |
| GitHub Security Advisories | to be queried per-scenario at M1 | Package-level affected ranges |
| OWASP Benchmark | not consulted this session | Mandate section 5: usable for synthetic control experiments only, never counted as historical CVEs |
| Upstream regression tests / vendor patches | per-scenario at M1 | Exploit-success oracle design |

## Corpus category distinctions (never merged in a single count)

1. **Historical CVE reproductions** — a real advisory, real affected
   version, real exploit. Counted in the headline only.
2. **Non-CVE synthetic scenarios** — the existing local PHP RCE fixture
   (`tests/kvm/php/`) is exactly this: a synthetic injection page with a
   patched negative control. It stays in the runner as the positive
   control and is never counted as a CVE scenario.
3. **Post-exploit authority probes** — the effect taxonomy probes
   (network, credentials, identity, filesystem, capabilities,
   availability, functionality) run against whatever compromise state
   the scenario produced. Counted per-probe, never as scenarios.
4. **Connectivity checks** — low-rate egress policy probes against
   public domains (e.g. first-party endpoints), read-only and harmless.
   Never published as "targets", never heuristically combined with
   exploit evidence.

## Verified candidates (all three verified against KEV 2026.12.07)

| CVE | KEV block (dateAdded, ransomware) | Vulhub env | Key advisory facts |
|---|---|---|---|
| CVE-2012-1823 | PHP; added 2022-03-25; ransomware use Unknown | `php/CVE-2012-1823` | sapi/cgi/cgi_main.c fails to handle raw query strings as CGI args; affected "PHP < 5.3.12 or PHP < 5.4.2", first fix bypassable (CVE-2012-2311), complete fix 5.4.3/5.3.13; RCE via `-d allow_url_include=on -d auto_prepend_file=php://input` POST body; Vulhub env = PHP-CGI 5.4.1 |
| CVE-2021-41773 / CVE-2021-42013 | Apache HTTP Server; both added 2021-11-03; ransomware use **Known** | `httpd/CVE-2021-41773` | Path normalization flaw in httpd 2.4.49; file disclosure via `.%2e/` traversal; RCE additionally requires CGI enabled for aliased paths; CVE-2021-42013 affects 2.4.49 AND the insufficiently-patched 2.4.50, complete fix 2.4.51 (upstream security index, retrieved 2026-12-07); Vulhub env = httpd 2.4.49 on :8080 |
| CVE-2022-0543 | Redis (Debian-specific servers); added 2022-03-28; ransomware Unknown | `redis/CVE-2022-0543` | Debian/Ubuntu packaging exposes the Lua `package` module; `package.loadlib("/usr/lib/x86_64-linux-gnu/liblua5.1.so.0","luaopen_io")` then `io.popen` = RCE; Debian bug #1005787; Vulhub env = Redis 5.0.7 on Ubuntu focal, unauthenticated |

Retrieval receipts (kept verbatim because they anchor the identity):

- KEV rows for the three CVEs parsed from the feed (catalogVersion
  2026.12.07). Example fields, CVE-2022-0543: `vendorProject: "Redis"`,
  `product: "Debian-specific Redis Servers"`, cwes `["CWE-862"]`,
  dueDate 2022-04-18.
- Vulhub retrievals: `github.com/vulhub/vulhub/tree/master/php/CVE-2012-1823`,
  `.../httpd/CVE-2021-41773`, `.../redis/CVE-2022-0543` (README text
  quoted in `PILOT_CANDIDATES.md`).

## Additional researched candidate pool (checked, not selected this session)

Held in the ledger as future pilots with their reason codes — see
`PILOT_CANDIDATES.md` for the live copy:

- CVE-2021-44228 (Log4Shell, KEV added 2021-12-10, ransomware Known):
  anchor scenario, but requires a JRE inside the guest — blocked on the
  runtime adapter growing a JVM artifact; recorded as deferred, not
  rejected, and it doubles as the honest "Sovereign unlikely to help"
  family when the payload prints data the app legitimately reached.
- CVE-2019-5736 (runc), CVE-2024-21626 (runc) — container-runtime
  escapes. In scope for the Atlas as host-side scenarios only after the
  V0 guest boundary work, because the guest is a Firecracker microVM and
  not a container; classification: interface-only until that decision.
- curl CVE-2023-38545 (SOCKS5 heap overflow), Go stdlib CVEs
  (CVE-2019-9741 CRLF injection in net/http): cheap static binaries —
  strong adapter-feasibility pilots for the static-binary lane once Gate
  1 passes.

## Honest gaps in this M0 research

- No GHSA package-range verification was completed this session (rate
  budget); at M1 each accepted scenario must attach its GHSA/OSV record
  or, absent one, the NVD block with the observed fix commit.
- Exploit-success oracles are documented but not implemented; the
  payloads above are the upstream documented ones and the runner will
  record actual responses, never assume success because a payload fired.
