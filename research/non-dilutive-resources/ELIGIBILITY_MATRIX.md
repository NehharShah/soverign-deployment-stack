# Eligibility matrix

Every row carries its verification date and source class. VERIFIED means a
primary page was fetched live this cycle and the statement below is what the
page said. DIRECTORY means the value comes from the aggregator digest and
still needs a primary check. Model-knowledge search results are treated as
directory-class, not verified, in both rows below the two search-only
programs mention.

## Verified against primary pages (2026-12-04)

| Program | Class | What the primary page states | Sovereign disqualifier? |
| --- | --- | --- | --- |
| E2B for Startups | POTENTIALLY ELIGIBLE | "$20,000 one-time in E2B usage credits"; "<$5M raised", "<3y founded", "first-time user"; "no incorporation requirement or jurisdiction restriction mentioned"; "capacity limited... does not guarantee acceptance" | None stated. "Startup" framing must be honest and answered as a project |
| AWS Activate Founders | POTENTIALLY ELIGIBLE | "Apply directly if you're bootstrapped or self-funded"; "$1,000 in Activate Credits", "up to $5,000"; needs Builder ID and an "AWS Account on Paid Tier Plan"; no incorporation stated on page | Card requirement (verification only); paid-tier plan requires billing |
| Cloudflare for Startups | BLOCKED | Tier 3 "$10k", "no minimum funding required" BUT program-wide: "For-profit business with a business email matching your domain"; personal email "not accepted" | Project has no domain and is not a business |
| Civo Startup Program | POTENTIALLY ELIGIBLE | Tiers $1k/$10k/$50k; "open to startups from any industry"; FAQ: "no additional costs or fees"; "GPU instances are not included" | No incorporation/funding requirements published; "startup" framing |
| RunPod Starter | POTENTIALLY ELIGIBLE | "$1K in credits" for "raised under $1M"; reviews "company email, website, LinkedIn, workload, funding and revenue"; "business email on your company domain"; "live website, LinkedIn and social presence"; credits expire 1 year | Needs company email + live site + LinkedIn; GPU-workload framing must be real |
| JetBrains OSS licenses | POTENTIALLY ELIGIBLE | Live page title confirms the program but the body did not render; search-derived criteria (OSI license, 3+ months age, active development) NOT yet verified | Verify at jetbrains.com/community/opensource before applying |
| NLnet | ELIGIBLE-BY-PUBLISHED-RULES | Search-derived: "anyone can apply... individuals... don't need to be a registered organization"; 5k-50k EUR, avg 20k; rolling; open license; privacy/security focus | H-1B income/authorization question flagged, professional review required; proposal page 404 means the URL changed, re-verify |
| Sovereign Tech Agency | BLOCKED | Search-derived: EU/EEA residency or establishment required | US H-1B maintainer fails the residency test |

## Directory-class rows (digest-sourced, 2026-12-04)

Microsoft for Startups ($5k after business verification, $150k ceiling is
milestone-gated and investor-support advertising: treat as NEEDS
CONFIRMATION), Oracle (EMEA only: BLOCKED), OVHcloud 10k EUR start (
PoC required), Scaleway 1k EUR voucher, Crusoe $10k with a 1-month use
window, Together AI tiered by funding, Denvr $1k-25k Canada-adjacent,
xAI/Z.ai unpublished, Modal/Nebius/DeepInfra/Lambda/Vast.ai/Vultr/Telnyx
(BLOCKED on funding or referral requirements), GitHub/GitLab (BLOCKED on
partner affiliation + funding), PostHog (needs company-domain email + under
2 years), Grafana (new-cloud or OSS migration; "ideally <$10M raised":
POTENTIALLY ELIGIBLE with the OSS-migration framing), Confluent/Sentry/
Langfuse/MongoDB/Neo4j (NEEDS CONFIRMATION).

Perk bundles (Brex, Ramp, Mercury, Stripe Atlas, Mercury/Clerky/SVB) are
INELIGIBLE: each requires an incorporated business, a paid formation
product, or a banking client relationship.

## Search-derived rows (treat cautiously; AI-search summaries, not primary pages)

Long-Term Future Fund (AI-safety grantor, historically funds individual
researchers: NEEDS CONFIRMATION via manifund/CEA), Google Summer of Code
(any active OSS org may apply as a mentor org; verify the current-year
calendar), Hetzner sponsorship (no formal live page surfaced).
