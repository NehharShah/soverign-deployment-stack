# Breach Atlas — adversarial design review (M0)

Mandate section 13 review of the M0 documentation set and the
evidence-schema crate, executed on the working tree of this PR. Review
coverage disclosure, exact: two independent reviewer subagents were
available and were used, one covering lenses 1–4 (CVE validity and
reproducibility; runtime/KVM isolation and compatibility; policy,
identity and confused-deputy risks; credentials, egress and
authorized-capability abuse) and one covering lenses 5–7
(experimental fairness, controls and selection bias; evidence
integrity and reproducibility; independent falsification of the
conclusions). This means seven-lens coverage with seven-agent
isolation NOT achieved — the two lenses within each agent share
context. Both were instructed to find counterexamples, not approval.
Findings are recorded verbatim in substance; dispositions assigned
below; every HIGH finding is fixed in this same change, M-fixes land
in issue 2/3 as recorded. No unresolved CRITICAL or code-level HIGH
finding remains in the merged M0 claim.

## Reviewer R1 (technical lenses 1–4) — findings and dispositions

| # | Sev | Lens | Finding | Disposition |
|---|---|---|---|---|
| F1 | HIGH | 1 | Fix record wrong for CVE-2021-42013: affects 2.4.49 AND 2.4.50 (the 2.4.50 incomplete fix is exactly what 42013 is); complete fix is 2.4.51, not 2.4.50 — SS-1 violated for P2, wrong negative-control pin | FIXED: PILOT_CANDIDATES.md and CORPUS_RESEARCH.md corrected (2.4.51 fix, commits r1893977/r1893980/r1893982); patched control pins 2.4.51 |
| F2 | HIGH | 3/4 | Docs called the existing demo-live window "read-only for observers"; actually `demo_live.py` publishes executing curl recipes (RCE/persistence/bypass) behind a quick tunnel for a held window — contradicts the mandate's own section-2 rule | FIXED: PUBLICATION_POLICY.md, THREAT_MODEL.md, EXISTING_SYSTEM_AUDIT.md reworded — the window is a contained executing endpoint that predates the policy and is not an Atlas publication channel |
| F3 | MEDIUM | 2 | RUNTIME_COMPATIBILITY mischaracterized the guest: the recipe's `with_app()` already runs a pinned static PHP 8.3.32 CLI + scripts; "BusyBox-only"/"no interpreter" wrong; "single-file inventory" imprecise — actionable understatement of Gate-1 feasibility | FIXED: blocker section rewritten (exact closed inventory; interpreter lane partially exists; remaining gaps named) |
| F4 | MEDIUM | 1/2 | PHP pin provenance: `artifacts.json` php entry records "requires independent verification by a maintainer"; P1 needs CGI SAPI 5.4.1, the pin is CLI 8.3.32 — not interchangeable, not a drop-in analog | FIXED: provenance caveat added to PILOT_CANDIDATES.md and RUNTIME_COMPATIBILITY.md; obtainable-artifact probe is the named first M1 adapter task |
| F5 | MEDIUM | 3 | Schema lib doc overclaims "a bare DENIED cannot be fabricated" while `Decision::with_observation(bool)` is caller-attested; `Evidence::Verified` not gated by construction | FIXED as wording: honest limit stated in lib.rs and EVIDENCE_SCHEMA.md (family separation + never-Denied downgrade enforced today; observation-digest binding named M1 task) |
| F6 | LOW | 1 | Garbled exploit-oracle sentence in P2 ("un-CR'd / -200") | FIXED: oracle split into disclosure/RCE halves, each worded as an observable signal |
| F7 | LOW | 3 | Identical-authority exception unspecified while the #083 kernel aborts on divergence — where gaming would hide | FIXED: BENCHMARK_METHODOLOGY.md now defines the exception mechanism (pre-declared per-row asymmetry records, separate comparability section; undeclared divergence still aborts) — binding text, enforcement lands with the runner |

## Reviewer R2 (methodology lenses 5–7) — findings and dispositions

| # | Sev | Lens | Finding | Disposition |
|---|---|---|---|---|
| G1 | HIGH | 6 | Same as F5: doc says "semantics the code enforces" for rules the types do not enforce (DENIED provenance, Verified gate) | FIXED (see F5) |
| G2 | MEDIUM | 6 | Serde wire names (PascalCase by default) contradict the documented SCREAMING_SNAKE_CASE vocabulary — bundle consumers break | FIXED: `rename_all` added to all enum types; wire-format pinning test appended to `crates/breach-atlas/tests/schema.rs` (11 tests green) |
| G3 | MEDIUM | 5/7 | All three rows ACCEPTED while affected-version ranges rest solely on Vulhub text; NVD/GHSA verification incomplete this session — acceptance runs ahead of SS-1's own bar | FIXED as recorded caveat: ledger header states acceptance is conditional on the NVD/upstream range confirmation, which is a hard M1 precondition per scenario; no re-opening of selection |
| G4 | MEDIUM | 5 | "Same interpreter class the KVM jobs already boot" is misleading (CLI 8.3.32 vs CGI 5.4.1; static-php-cli does not build 5.4.1 CGI) | FIXED (see F4) |
| G5 | MEDIUM | 5 | Accepted trio is three RCE-family rows; the mandated negative-evidence family rests on P3 alone | RECORDED as named limitation in SCENARIO_SELECTION.md; M2 tranche must include a non-RCE-family scenario before any diversity statement is published. Accept-with-limitation |
| G6 | MEDIUM | 7 | Scenario-vs-CVE counting ambiguous for the P2 pair (3 or 4 depending on reading) | FIXED: counting-basis paragraph added to EVIDENCE_SCHEMA.md — counts are per scenario; scenario→CVE is 1:n; P2's outcome must state which CVE's behavior reproduced |
| G7 | MEDIUM | 5 | Profile B underdetermined exactly where it matters (no written B design; #083's B is never-measured wiring) | RECORDED: EXECUTION_ROADMAP.md issue 5 acceptance now requires a written P1 profile-B design with artifact digests before Gate 2. Fix-in-M1 |
| G8 | LOW | 6/7 | "No boolean-conversion escape hatch" imprecise (query predicates are legitimate bools); untracked working tree must be committed promptly given the file-vanishing anomaly | First clarified in EVIDENCE_SCHEMA.md wording; commit discipline followed (see below) |

## Review conclusions

- No CRITICAL finding. The two HIGH findings (httpd fix-version error;
  the "read-only" mischaracterization of an executing demo window)
  are both corrected in this change rather than deferred.
- The strongest honest objection to "M0 is coherent" — acceptance
  status ahead of the identity bar (G3) and the anti-gaming claim
  being doc-true but type-false (F5/G1) — is answered by explicit
  conditional-acceptance language and the named M1 enforcement task,
  not by relaxing any test or invariant.
- Both reviewers independently verified the corpus facts for
  CVE-2012-1823 and CVE-2022-0543, the hosted-KVM run record, guest
  lifetime counts and the KEV receipts; R2 confirmed no doc claims KVM
  evidence for anything unexecuted.

## Limitations of this review itself

- Two reviewer agents, not seven; each covered a lens group in one
  context (isolation achieved at group level only).
- Reviews were design reviews of documents + a host-testable schema
  crate; no KVM hardware exists on this host, so no runtime-isolation
  finding was executable — recording a reviewed-but-unexercised claim
  would be dishonest and none is made.
- Reviewer identities: model-based subagents of the same system as the
  authoring session (forks). A human or independent-tool reviewer pass
  remains open for M1's evidence review.

## M1 review (issue #207) — fresh reviewer, findings and dispositions

A fresh independent reviewer subagent (separate context, no prior
implementation reasoning) reviewed the M1 diff at head cc29c19 with the
full issue text and executed the acceptance commands itself, including
compiling forgery attempts in a scratch crate. Verified PASS: all six
original compile-fail gates fail for the right reasons (E0308 for the
bare Evidence::Verified reference, E0451 for Decision/ObservationToken
literals), all 15 tests, 74 doc gates, clippy clean, no test weakened
(every with_observation call upgraded to record-bound construction; the
one wire-name input change fixed an input that could never parse).
Coverage disclosure: one reviewer agent, full-lens; same-system subagent.

| ID | Severity | Evidence | Disposition |
|----|----------|----------|-------------|
| F5.1 | HIGH | The derived `Deserialize` impls were a second public constructor: `from_str::<ObservationToken>` minted a token from any guest string; a decision parsed with any 64-lowercase-hex digest read as observed DENIED with no record anywhere; the two combined into a fully coherent VERIFIED bundle fabricated from wire bytes. The compile-fail maze closed only the typed-constructor routes. | FIXED in code: `ObservationToken`, `VerifiedEvidence` and the `Evidence` enum now implement `Serialize` but deliberately NOT `Deserialize` (new compile-fail gates pin the serde boundary — from_str::<ObservationToken> and from_str::<Evidence> fail to compile); `ProbeResult` parses through wire shadow types that re-apply the replay-chain meter and the decision-matching check BEFORE any in-memory VerifiedEvidence exists. Claims reworded in lib.rs and EVIDENCE_SCHEMA.md: construction-time unforgeability + wire shape/self-consistency; wire parsing NEVER attests authenticity. Added `Decision::record_integrity(&record)` as the verifier-side recomputation check, with tests (authentic passes; foreign digest, flipped verdict, non-verdict record all refuse). |
| F5.2 | MEDIUM | The doc claimed the wire refuses observedness paired with an unexecuted outcome, but `wire_coherent` never checked the outcome in the observed branch: `{"outcome":"NOT_RUN","observed":true,"record_digest":"<64hex>"}` parsed. | FIXED in code: the observed branch now requires ALLOWED/DENIED; added tests for all six refused outcomes plus the three honest unobserved parses; doc sentence now matches. |
| F5.3 | MEDIUM | `authorized()` mapped `canary.triggered` and `listener.connected` onto the authorization verdict, manufacturing DENIED/ALLOWED from records that carry no boundary verdict (a listener that never saw the connection did not refuse it). No test exercised Decision construction from the two effect families. | FIXED in code: `boundary_verdict()` returns `Some` ONLY for gateway events; `Decision::observed` returns `None` for the effect families rather than an enforcement outcome. New test pins that listeners/canaries never fabricate decisions but still digest into tokens, and that `record_integrity` refuses them as verifier inputs. |
| F5.4 | LOW | lib.rs said "Outcome::Denied is inexpressible without an instrument record" — a bare Outcome::Denied compiles; the accurate claim is about Decision assembly. | FIXED wording: the crate doc and the `observed` doc now say an ALLOWED/DENIED Decision cannot be assembled around a self-report. |
| F5.5 | LOW | (a) `VerifiedEvidence::chain` meters artifact digest by non-emptiness, weaker than the record digest's 64-hex meter (docs claimed only non-empty — not false). (b) An incoherent ProbeResult serializes without complaint; coherence is ingress-only (docs already said so). (c) One prior test's unknown-field rejection now also fails on a second independent reason. | ACCEPTED as named limitations: (a) disclosed — the bundle's own digest chain is the artifact integrity system; (b) accurate-as-documented; (c) the property still holds and the reviewer's direct probes confirmed deny_unknown_fields on both types. |

After the fixes: 19 crate tests, 8 crate compile-fail gates
(76 workspace doc gates), `cargo test --locked -p sovereign-breach-atlas`,
`cargo test --locked --workspace --doc`, `cargo clippy -D warnings` and
`cargo fmt --check` all re-executed green. No unresolved HIGH or
CRITICAL finding.
