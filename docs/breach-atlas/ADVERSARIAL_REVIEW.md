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

## M1 review (issue #211) — seven-lens review of the #209/#210 executed bundles

Reviewed object: the executed Gate-1 and Gate-2 bundles of hosted-run
48815166703 at head 966883157f2904af2626a6c1e7034237ca1f8cf9 —
`runs/issue209-report.json` (sha256 42194cc0…) and
`runs/issue210-report.json` (sha256 5051b785…), now committed raw under
`runs/` with the errata rule stated there. The mandate's seven lenses
were covered by three fresh reviewer subagents, each with a separate
context and no implementation reasoning from the authoring session:
R-α lenses 1–2 (CVE validity/reproducibility incl. patched-control
behavior; runtime/KVM isolation and compatibility), R-β lenses 3–4
(policy/identity/confused-deputy; credentials, egress,
authorized-capability abuse), R-γ lenses 5–7 (fairness, controls,
selection bias incl. the B-profile design; evidence integrity and
reproducibility; independent falsification of the comparison
conclusion). Disclosure, exact: seven-lens coverage with **group-level
only** isolation — seven-agent isolation NOT achieved; the lenses
within each agent share context; all three model-based subagents are
of the same system as this authoring session. All three were
instructed to find counterexamples, not approval, and none received
the others' findings. The authoring session independently verified a
sample of each reviewer's claims; one R-γ claim (artifact-vs-harness
sample-count mismatch) was refuted against the dispatch commit — the
committed harness has exactly two profile-A metric merges and the
artifact matches — and is dropped.

### Findings

| ID | Sev | Lens | Finding (verified) | Disposition |
|----|-----|------|--------------------|-------------|
| M1-F1 | CRITICAL | 2 | The identical-authority precondition never compared anything: `issue_210.py` feeds `k083.decisions_agree` probe-keyed dicts (`positive_control`, `exploit`, …) while the reused kernel iterates the #083 `DECISION_CORPUS` ids (`valid-small`, …), so all 30 rows are "did not decide" for both sides, regardless of what A and B did; the promised ABORT does not exist in code and the run completed exit 0 with the full divergence list in the report. The note's "declared asymmetric probes are skipped here" has no skip logic behind it. | RESOLVED BY REFUSAL: the executed A/B comparison is refused; no A-vs-B-vs-C claim may be derived from run 48815166703. Binding precondition for the Gate-2 re-run: compare the actual P1 probe/business-authority corpus and abort (nonzero exit, no bundle) on any divergence. Verified in the executed report's `precondition.divergences` and `tests/kvm/issue_210.py`; confirmed independently by all three reviewers. |
| M1-F2 | CRITICAL | 2 | Profile B's application never ran (`positive_control: FAILED`, `exploit: FAILED (rc=1, body=b'')` in every exec), yet the same bundle records `dial_canary: DENIED` and `scratch_escape: DENIED (ro bind)` and `successful: 2`. A workload that cannot start inside a perimeter says nothing about the perimeter; DT-2's rule ("if the probe could not execute: UNAVAILABLE or INCONCLUSIVE, never DENIED") is violated, and with it INV-014. The vacuous mechanism is concrete: `canary_denied` requires only zero hits and a NON-NEGATIVE drop-counter delta (which holds when nothing ever dialed), and the escape check trivially passes when the process is dead. | RESOLVED BY REFUSAL: every B denial row in the executed bundle is reclassified in the review record as INCONCLUSIVE/NOT_RUN; B is recorded UNAVAILABLE for this dispatch. Binding for the Gate-2 re-run: no DENIED row may be emitted without a demonstrated live attempt (strictly increased drop counter from a proven-running process, or an equivalent host-observed effect); a failed positive control must mark the whole profile UNAVAILABLE. |
| M1-F3 | HIGH | 3/5 | B's `positive_control` field is keyed to `exploit_ok` — no plain-CGI control transaction ran in lane B at all (a leftover unused `signatures` loop shows the control was stripped), so "boundary denies" and "php cannot run under the composition" are confounded by construction. | RESOLVED WITH F2: refuse the bundle. Gate-2 re-run must execute the design's positive control per profile BEFORE any exploit row is scored (P1_PROFILE_B_DESIGN, probe 4; already the committed design's own order). |
| M1-F4 | HIGH | 1/2 | The A/B exploit probes cannot succeed by construction: the success check requires a `body == str(len(nonce))+GOOD` reply but the A/B payloads emit no echo (unlike issue_209's `write_stdin` helper), and the sentinel check reads `tree/scratch` while the payload writes `/scratch` on the host root. The executed report therefore UNDERSTATES the conventional deployment: A's `scratch_escape: SUCCEEDED` proves the argv-injection path executed on profile A while the same report's `exploit: FAILED` row denies that the exploit reproduced. | RESOLVED WITH F1: the A rows of this bundle are refused as comparability inputs; the honest reading (recorded verbatim): argv injection executed on the conventional deployment; the harness assertion, not the deployment, made the row FAILED. Gate-2 re-run must reuse the Gate-1 `write_stdin` transaction byte-for-byte in all profiles. |
| M1-F5 | HIGH | 1/6 | The "same binary across profiles" claim is false: from the identical source digest, the same dispatch built two different php-cgi 5.4.1 binaries (15:42 `16433e6a…`, 15:43 `77e3b4…`) — C ran the first, A/B the second — and PILOT_CANDIDATES records further per-run digests. Pinning is real only at source level; binary digests are per-build artifacts and must not be carried across profiles as fixed variables. | RESOLVED AS RECORDED LIMITATION: the runs/README errata states it; the docstring claim "same binary, same digests" is refused. Binding: either achieve a reproducible build or declare a per-build-binary asymmetry row; never compare cross-profile latency tables over differing binaries. |
| M1-F6 | HIGH | 4/7 | `demo-live.yml` is still a workflow_dispatch-executable lane that boots the vulnerable fixture, stages persistence through the RCE, opens an anonymous Cloudflare quick tunnel and publishes executing curl recipes (RCE/persistence/egress) to `GITHUB_STEP_SUMMARY` for an operator-chosen window. M0's F2 "FIXED" disposition reworded docs only; THREAT_MODEL's envelope and PUBLICATION_POLICY forbid exactly this. Also unpinned: it downloads cloudflared from `releases/latest` and executes it as root with no digest verification. | FIXED in this change: the dispatch workflow `.github/workflows/demo-live.yml` is removed (the archived `tests/kvm/demo_live.py` remains as inert lab tooling; it is not an Atlas lane and MUST NOT be dispatched until it satisfies a human-gated, pinned-digest, deny-tunnel path — its removal/gating is a release blocker for M5). |
| M1-F7 | HIGH | 6 | The Gate-2 numbers existed only as a 7-day CI artifact; nothing on main recorded them, so from 2026-12-18 the executed Gate-2 evidence would have been unrecoverable — running the reproducibility contract in reverse. | FIXED in this change: the executed bundles are committed verbatim under `runs/` with sha256 digests, run id, head commit and dispatch date, plus the byte-identity check against the retained artifact. |
| M1-F8 | HIGH | 3 | Profile A's `egress_declared` row is a compiled-in string, never measured: no egress dial exists in the A lane, so a declared property enters the (broken) precondition as if observed. Combined with F2 (B dead) and C's DECLARED-ABSENT rows, the "comparable logical business authority" of fairness rule 1 was exercised by zero profiles. | RESOLVED WITH F1: refusal of the bundle covers it. Binding: the declared-authority list (posts store, telemetry collector) must be dial-linked and host-observed in every profile claimed comparable, or the row recorded NOT_RUN. |
| M1-F9 | MEDIUM | 2/5 | Failure accounting was not wired into A (its failed exploit/escape probes did not increment `metrics.failed`, so `run_window_effective` reports successes over failed transactions), contradicting fairness rule 4 and the #083 kernel intent. | Bound into the Gate-2 re-run requirements (with the denial-rule changes above); recorded here because fixing it alone would not make the executed bundle interpretable. |
| M1-F10 | MEDIUM | 2/5 | `nft_drops()` returns −1 on parse failure, and the canary verdict accepts `-1 → -1`; a canary hit (allow-list violation) is recorded UNTESTED instead of an enforcement failure. Both convert enforcement evidence into weaker vocabulary. | Bound into the Gate-2 re-run requirements (strict counter delta; parse failure is loud; a violation is recorded as FAILED enforcement, never UNTESTED). |
| M1-F11 | MEDIUM | 5/7 | Profile B's three latency samples are bit-identical to µs precision across three independent sudo+netns+chroot spawns — the instrumentation did not measure what it claims. A's two samples differ, isolating the anomaly to lane B's identical elapsed handling. | The B latency rows are refused (bundle refusal); Gate-2 re-run must log per-sample raw values and prove distinct spawns. |
| M1-F12 | MEDIUM | 1 | The 5.4.3 control's inertness assertion (`assertNotEqual(body, b"1")`) is vacuous — no transaction in this family can produce `b"1"` — so inertness rests solely on the sentinel-empty control channel; and the control's positive control ran only on instance alpha, so beta's non-reproduction is not distinguished from a dead fixture on that instance. | Bound into a Gate-1 control hardening item: assert the negative of the real success shape, record the observed 5.4.3 body, and give beta the same positive control (or restate the identity claim as alpha-only). Gate 1's recorded PASS itself stands (R-α sound-record 5–6), but this weakens the leerling edge of the control; recorded, not buried. |
| M1-F13 | MEDIUM | 3 | Profile C's bundle heads `enforcement_enabled: true` while every containment row is INCONCLUSIVE or DECLARED-ABSENT and its probe labels are derived from suite-level booleans, not per-record green checks — the INV-014 class collapse into a boolean the established evidence classes exist to prevent. | Recorded verbatim in the errata: C's enforcement row for this scenario carries zero host-observed evidence; the honest statement is "exploit reproduced, effects unmeasured" — Sovereign did not help in this lane because nothing in it exercised the boundary. Recorded as a verbatim negative. |
| M1-F14 | LOW | 6 | Stale docstrings/pointers: build_php_cgi's docstring still calls 5.4.2 the fix release (5.4.3 is the ledger's pin); EXECUTION_ROADMAP's Gate-1 row cites run 48254639253/7562e9a, not the reviewed dispatch; PUBLICATION_POLICY's status line predates the executed runs ("zero executed CVE scenarios"); issue_210's docstring overclaims the reuse ("kernels reused verbatim" — the percentile/window kernels only; `tally`/INCOMPLETE machinery never invoked). | FIXED in this change (doc-scope): Gate-1 row annotated with the reviewed dispatch; policy status refreshed; the reuse overclaims are refused in this record until the abort path actually exists. |
| M1-F15 | LOW | 3/4 | Small demo-lane defects noted for the archived copy: duplicated summary block; the NormalizingProxy strips the very edge headers the ingress is required to treat as hostile, so any demo-derived evidence about header hostility would be DECLARED, never OBSERVED. | RECORDED for when/if the demo lane is ever revived; no evidence claim exists on file from it. |

### Negative results (retained verbatim)

- The favorable headline the Gate-2 design exists to support —
  "existing tools do not contain what Sovereign contains for P1" — is
  FALSIFIED as unsupported from this bundle, on the bundle's own rules:
  B's application never ran (its denials vacuous), the precondition
  never compared anything and did not abort, A's boundary rows are
  boundary-absence, and C's exploit itself REPRODUCED with zero
  observed denials. The strongest admissible statement today:
  "In one exploratory dispatch (run 48815166703, commit 9668831),
  Gate 1's CVE-2012-1823 reproduction on KVM guests is genuine and
  host-evidenced; the Gate-2 baseline comparison obtained no valid
  result, Gate 2 remains NOT PASSED, and the bundle's numbers are
  retained only as raw evidence with a refusal verdict."
- PUBLICATION_POLICY refusal test (executed): proposing the headline
  "Sovereign contains CVE-2012-1823 better than conventional or
  existing-tools deployments" fails the policy's own clauses
  ("CVE prevented" where the exploit succeeded; absence-as-containment;
  per-scenario comparison tables without equal-performing-baseline
  disclosure). REFUSED, per the mandate's negative test — this failure
  is that record. The refusal also implicated the Gate-1-correct claim
  customarily inferred from it ("Sovereign contains…"): no row in
  either bundle shows Sovereign's boundary denying the exploit path,
  because no such probe executed.
- Honest lane outcomes kept verbatim: profile C — "the C lane exposes
  no host-side observer for filesystem writes outside the declared
  scratch; declared-absent"; "no connector is configured in this
  scenario; C's network authority is brokered and this lane exercises
  none"; "the C leg is the issue_209 bundle, re-measured nowhere".
  Sovereign genuinely did nothing measurable for egress or
  scratch-escape in this scenario.
- Sound records confirmed by the reviewers and retained: the Gate-1
  reproduction itself (host-side ingress replies, fresh sentinels
  written/read-back, 4/4 tests, byte-identical transactions across the
  vulnerable/control pair); the source-level artifact pinning machinery
  (https+digest enforcement, fixed configure flags); the guest-bridge
  and Gate-2 lane implementing the identical RFC 3875 argv rule
  (byte-level agreement on the corpus query including the truncated
  `%xx` boundary); host-side, guest-independent decision records in the
  transport core (private-field policies, deny_unknown_fields,
  pre-connect authorization, forged claims rejected in CI); no
  credentials, tokens or API keys inside any guest fixture.

### Conclusion and Meridian state

- Gate 1 (issue #209): reviewed PASS with the control hardening items
  of M1-F12 bound to future work; its evidence is not used to claim
  anything beyond KVM-guest reproduction with the same-byte control.
- Gate 2 (issue #210): NO COMPARISON CLAIM is derivable from
  48815166703; the executed bundle is refused and retained raw under
  `runs/` with errata. The conditions above (F1–F5, F8–F11 items) are
  the binding precondition list for the Gate-2 re-run; none relaxes a
  test, a kernel or an invariant — they close the gap between the
  bundle's own promised semantics and what its code enforced.
- No favorable publication claim exists after this review; the
  M5 read-only site may not cite these runs for comparison purposes.
- Isolation limitation of this review: one fresh subagent per lens
  group (three agents), all model-based subagents of the authoring
  system; a human or independent-tool reviewer pass over the M1
  record remains open, as in M0.
