# First real release gates — verification status (work item 085)

The bootstrap state ("all twenty UNMET / UNVERIFIED") was a fill-in.
Work item 085 checked each criterion against the RECORDED evidence and
classifies below, using the honest INV-014 vocabulary. This document
is NOT a release label: publishing a release remains a separate,
explicit maintainer action, and
bootstrap CI never counts as runtime validation. Reporting ownership: the maintainer — release decisions
and the hardware-limb authorization (KVM rounds) are theirs; the
automation records evidence only. Vulnerability reporting and
response ownership: SECURITY.md's private-advisory flow — its
availability was UNCONFIRMED at this review's check time (a real
reporting channel and a response commitment must exist BEFORE a
release; this condition is recorded here as an open release
assumption owned by the maintainer).

| # | Criterion | Evidence (recorded) | Status | Limitation that scopes it |
|---|---|---|---|---|
| 1 | ordinary application runs | docs/evidence/008.md; the CLI/integration suites (verification UNIT/INTEGRATION rows) | VERIFIED on this host | no guest implies no end-to-end app; the #62 workflow requires KVM |
| 2 | genuine RCE can be demonstrated | docs/evidence/017.md, 018.md, 062.md | OBSERVED in the KVM suites; DECLARED/UNKNOWN on consolidated re-run | the CI KVM limb is down (billing); hardware freshness requires a round |
| 3 | attacker cannot obtain unrestricted network | docs/evidence/011.md, 016.md, 018.md | OBSERVED in the KVM suites (same limb condition as #2) | consolidated re-run outstanding |
| 4 | attacker cannot access cloud metadata | docs/evidence/016.md, 018.md, 031.md, 034.md | host-side VERIFIED; guest limb as #2 | consolidated re-run outstanding (see the matrix/AT-004) |
| 5 | attacker cannot retrieve broker-owned credentials | docs/evidence/029.md, 034.md | host-side VERIFIED; guest limb as #2 | guest-credential burial re-verified only within the #18 stack |
| 6 | attacker cannot modify immutable root | docs/evidence/044.md, 045.md | DECLARED/UNKNOWN (suite-recorded as unexecuted on KVM; the 082 review's R6 limb) | the suite has never executed on hardware; CI billing is the owner condition |
| 7 | attacker cannot persist executable compromise after replacement | docs/evidence/045.md, 047.md, 048.md | DECLARED/UNKNOWN (suite-recorded as unexecuted on KVM; the 082 review's R6 limb) | as row 6 |
| 8 | declared capabilities continue functioning | docs/evidence/058.md, 019.md | VERIFIED on this host | capability workflows covered by the integration suites |
| 9 | undeclared capabilities are denied | docs/evidence/020.md, 022.md, 041.md | host-side VERIFIED | the compiled-policy subset gate holds; fuzz/property suites (077-080) unchanged-green |
| 10 | `sovereign prove` correctly describes maximum authority | docs/evidence/039.md, 040.md | host-side VERIFIED | the human+JSON reports are pinned; contextual scope only |
| 11 | OCI artifacts work | docs/evidence/050.md, 051.md | host-side VERIFIED (digest ingestion/manifest/lifecycle) | no registry round on hardware in this milestone |
| 12 | SPIFFE-compatible identity exists | docs/evidence/064.md | host-side VERIFIED (policy-level) | no live SPIRE deployment round recorded |
| 13 | OTLP works | docs/evidence/065.md | host-side VERIFIED (policy layer) | no live collector round recorded |
| 14 | Terraform works | docs/evidence/066.md | host-side VERIFIED (provider V0 semantics) | no live apply round recorded |
| 15 | Tailscale is supported but optional | docs/evidence/055.md, 068.md, 069.md | host-side VERIFIED (INV-015 optional) | remote-provider path needs the KVM limb for end-to-end sweep |
| 16 | fully self-hosted deployment is possible | docs/evidence/069.md, 075.md | VERIFIED design + host-side semantics | live self-hosted round requires hardware |
| 17 | Kubernetes adoption path exists | docs/evidence/072.md, 073.md | host-side VERIFIED (operator reconciliation core + hardened chart pins) | no live cluster round recorded |
| 18 | security limitations are clearly documented | THREAT_MODEL.md; docs/evidence/082.md (the independent adversarial release review + its residual-limits record) | VERIFIED (this round's review RECORDED the environment blocker + disclosed residuals) | the review's R6 owner action (billing) is open |
| 19 | attack suite is automated | docs/evidence/084.md (the AT-001..AT-020 aggregator, never-skip guest leg) | VERIFIED linkage + DECLARED consolidated run | the OBSERVED-ON-HARDWARE consolidated run is the same open limb |
| 20 | architecture does not depend on Sovereign SaaS | docs/evidence/069.md, 075.md | VERIFIED (INV-015 rows and the self-hosted architecture) | no Sovereign SaaS exists to depend on |
