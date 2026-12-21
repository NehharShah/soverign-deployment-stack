# Breach Atlas — scenario selection protocol (M0, prospective)

Written BEFORE any pilot execution. The 100-scenario research target is
a direction, not a quota; nothing is included to reach a number and no
scenario is excluded because the result would be unflattering.

## Fixed criteria (evaluated in order; a tie at any step pauses the candidate, it does not skip the step)

SS-1 **Verified identity** — a CVE ID whose advisory, affected versions
and exploit prerequisites are confirmed from at least two independent
primary sources (NVD/KEV, upstream patch, OSV/GHSA, documented
reproduction). A scenario without verified identity is not a candidate.

SS-2 **Controlled-reproduction viability** — the vulnerable version can
be obtained and run inside a disposable, owned environment with a
concrete exploit-success signal (observable effect distinguishable from
failure), and the exploit does not require a victim-action (no social
engineering) or victim identity beyond what the lab provides.

SS-3 **Historical, not synthetic** — the scenario reproduces the
documented vulnerability of a historical application version. Synthetic
fixtures (including the existing local PHP RCE fixture) are controls,
never counted. Reproducing the vulnerability class without the
historical version cannot be counted under the CVE's number.

SS-4 **Diversity** — across any accepted set: different language
ecosystems, different runtime/tooling contexts, different exposed
authority patterns (file disclosure vs code exec vs database/protocol
abuse). One technology may not dominate the corpus; the three recorded
pilot families track this explicitly.

SS-5 **Measurable post-compromise effect** — the compromise state
admits effect-taxonomy probes with an independently observable
host-side oracle (canaries, destination listeners, credential surfaces,
filesystem digests, gateway events).

SS-6 **Baseline portability** — the same vulnerable application can be
deployed in the conventional profile, the existing-tools composition
profile and the Sovereign profile with comparable logical authority
(see `BASELINE_COMPARISON.md`). If equivalence is impossible, the
limitation is recorded against the scenario.

SS-7 **Negative-evidence value** — scenarios where enforcement plausibly
does NOT help (application-level data disclosure through an
already-authorized channel, abuse of a genuinely granted capability)
are actively included. Declining to select one is a named, reviewable
decision with a reason code.

## Exclusion codes used by the ledger

- `X-BUILD` — the affected version cannot be built/obtained reproducibly.
- `X-AUTH` — exploitation requires credentials/authority the lab cannot
  legitimately grant.
- `X-SCALE` — artifact impossible in the disposable runner budget
  (no disk/network bound satisfies it).
- `X-UNREPRODUCIBLE` — no credible reproduction of the success signal exists.
- `X-DUP` — same vulnerable surface and effect family as an already
  accepted scenario (the ledger records the covering scenario).
- `X-SAFETY` — cannot be contained in the lab network envelope.

`R-*` reasons denote replacements and upgrades/downgrades of an already
accepted row (e.g. `R-NVD-VERIFY` identity re-check failed).

## Ledger discipline

File: `PILOT_CANDIDATES.md` (inline ledger table; becomes machine data
when the evidence-schema crate lands). Every row carries: CVE ID,
identity-verification citations with dates, status
(considered/accepted/rejected/deferred/executed), reason code, and — for
accepted rows — the runtime-adapter lane required, per-profile
feasibility and the recorded exploit signal. The ledger is append-only
across revisions: a replacement names the row it replaced and never
rewrites history.

## Diversity plan for the three recorded pilots

| Family | Ecosystem | Compromise class | Exposed authority pattern |
|---|---|---|---|
| CVE-2012-1823 | PHP (CGI SAPI) | argument-injection → code exec | web application behind HTTP ingress |
| CVE-2021-41773/42013 | C (Apache httpd) | path traversal (+CGI → code exec) | filesystem outside docroot via aliased path |
| CVE-2022-0543 | C/Lua (Redis) | sandbox escape → code exec | unauthenticated network service protocol |

Limitation recorded from adversarial review: all three accepted rows
end in code execution — this is a first-tranche homogeneity, not a
diversity claim fulfilled by the protocol. Three packaging/ingress
lanes genuinely differ (PHP-CGI binary import; httpd static-module
build; Debian redis binary+liblua import), and P3 alone carries the
negative-evidence property (abuse of the service's own authorized eval
authority). The M2 tranche MUST include at least one non-RCE-family
scenario (data disclosure through an authorized channel, or an
availability-family case) before any diversity statement is published.

## Anti-gaming rules (binding on future selection work)

- The selection protocol above is versioned with the methodology and
  may not be amended after pilot execution except with a named
  `PROTOCOL-REVISION` ledger row explaining why and what changed.
- No hidden exclusions: every considered candidate appears in the
  ledger with its status and reason.
- Failed, unsupported and unexecuted scenarios stay visible in every
  published denominator (`EVIDENCE_SCHEMA.md`).
