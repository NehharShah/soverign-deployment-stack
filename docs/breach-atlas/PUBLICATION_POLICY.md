# Breach Atlas — publication policy (M0)

## What a public claim requires

A headline like the mandate's sample sentence — "We reproduced
historical vulnerabilities in real applications and measured what
attackers could still do after compromise" — is permitted only after
Gate 1/2 evidence exists per `EXECUTION_ROADMAP.md` and the M1 adversarial
review has dispositioned every HIGH/CRITICAL finding. Today the honest
headline for this repository is "research and audit stage": M0 docs,
three accepted candidates, zero executed CVE scenarios. Status
refreshed 2026-12-14 (M1 review, issue #211): Gate 1 (issue #209) has
executed — one CVE genuinely reproduced in KVM guests with host-side
evidence; Gate 2 (issue #210) executed once but its comparison bundle
is REFUSED by the M1 adversarial review (zero valid baseline
comparisons — ADVERSARIAL_REVIEW.md, M1-F1 through M1-F8; the raw
bundle is retained under runs/ with a refusal verdict). The honest
headline remains "research and audit stage": one reproduced scenario,
no comparison claim.

## Required public counters (the M5 read-only site)

- number of candidates researched; number accepted; number actually
  executed; number with genuinely reproduced exploits;
- compatibility failures and unsupported scenarios (counted, listed);
- inconclusive experiments;
- per-scenario baseline-vs-Sovereign attacker effects (probe tables);
- residual authorized-capability abuse (CVE-2022-0543-style rows);
- measured operational costs when they exist, UNKNOWN otherwise;
- per-scenario evidence bundles and raw reproducibility artifacts.

All counts derive from the ledger + bundles; nothing is hand-updated on
the site. A bundle the public site cannot render is made visible as an
index row with its digest instead of silently dropped.

## Forbidden on the public site

- Exposing any arbitrary-code-execution endpoint, public exploit
  console or tunneled live window. Correction recorded from review: the
  EXISTING demo-live window (`tests/kvm/demo_live.py`, #203–#205 lineage
  prints curl recipes for the RCE/persistence/bypass probes to the step
  summary behind a Cloudflare quick tunnel for a held window) is an
  EXECUTING — albeit contained and disposable — guest endpoint, not a
  read-only page. It predates this policy and must NOT be reused as an
  Atlas publication channel; Atlas public surfaces are read-only, and
  live exploit execution stays inside separately controlled runner
  sessions.
- Fake, seeded or placeholder results presented as completed experiments.
- "CVE prevented" claims where the exploit succeeded; any implication
  that arbitrary production websites remain compromised once a lab
  reproduction succeeds.
- Universal containment percentages; leaderboard framing; per-CVE
  vendor shaming beyond the advisory facts.

## Honest-comparison clauses (mandatory in every report)

- If the existing-tools composition (profile B) performs equally well,
  say so, prominently.
- If Sovereign performs worse, is slower, or cannot run the scenario,
  say so in the same paragraph as any benefit claim.
- Unfavorable results are not buried; the ledger and the findings list
  are part of the site.

## Reproducibility contract for readers

For each published scenario: the bundle names the exact runner commit,
artifact digests, environment prerequisites (including the named
hardware gates) and step-by-step reproduction. A reader with identical
prerequisites should be able to re-run the scenario and obtain the same
outcome/evidence classes or find a discrepancy — and discrepancies are
welcome as issues, not treated as attacks on the project.
