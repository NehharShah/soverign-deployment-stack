# ExecPlan — issue #213 (M3): selection-bias audit + ten-scenario corpus

## Purpose

Complete the M3 gate of the Breach Atlas ladder: ten independent
executed scenario bundles under `docs/breach-atlas/runs/` plus the
selection-bias audit of the pilot ledger, under the binding selection
protocol (`SCENARIO_SELECTION.md` SS-1..SS-7) and append-only ledger
discipline. M4 (batch machinery) and M5 (public site) are later
sub-milestones of the same issue and are NOT begun until M3's evidence
exists (issue text: "each expanding only through its evidence gate").

Issue: <https://github.com/NehharShah/soverign-deployment-stack/issues/213>
Internal ID M3. Branch: `issue-213-m3-corpus` from 0eb93aa.

## Context

- Gate 1 passed (P1 CVE-2012-1823, run 48254639253; re-run 48815166703).
- M2 complete (issue #212): P2 CVE-2021-41773/42013 (httpd 2.4.49,
  cgid lane) and P3 CVE-2022-0543 (Debian redis 5.0.7 + liblua) all
  four scenario legs TRUE in `runs/issue212-report.json`
  (sha256 be926163…), CI run 50272884398 at f203f4a.
- DBA PR #323 merged; Gate 2 remains NOT PASSED with binding
  conditions (ADVERSARIAL_REVIEW.md M1-F1…F5, F8–F11).
- Executed corpus = 3 scenario families, all ending in code execution;
  SS-4/SS-7 homogeneity known and the M2 tranche's diversity
  requirement still unmet → M3 MUST include at least one non-RCE-family
  scenario (disclosure/availability/negative-evidence class).
- Ledger: `docs/breach-atlas/PILOT_CANDIDATES.md` (append-only).
  Deferred pool: Log4Shell (L4 JVM), runc escapes (out-of-boundary),
  curl SOCKS5 (narrow effects), Go net/http CRLF (L1).

## Progress

- [x] Preflight, branch, NEXT pointer.
- [x] ExecPlan (this file).
- [x] 2026-12-20: candidate research + SS-1 identity verification; ledger
      rows P4–P10 appended (PR #325).
- [x] P5 Shellshock lane (build_p5_bash.py + issue_213.py + ci.yml steps).
- [x] P5 EXECUTED: run 50604459315 (head 2fbea8d…) all four legs green
      (vulnerable control+UA-injection, bash-5.1.16 control both);
      replaced_legs {}; bundle runs/issue213-report.json verbatim
      (sha256 e2eb9c90…); ledger rows appended with the retained
      bring-up diagnostic trail. Twelve bring-up iterations, each a
      distinct root cause fixed from its raw log (see ledger note).
- [ ] Remaining lanes (each on its own branch after PR #325): P7 Exim
      (stretch 4.89-2+deb9u3 vulnerable / 4.89-2+deb9u7 fixed;
      snapshot URLs recorded in memory), P4 Heartbleed (openssl
      1.0.1c build / 1.0.1g control), P9 ImageMagick PNG read,
      P6 Samba, P10 libssh, P8 ImageTragick (X-BUILD/replacement
      decision at its turn).
- [ ] Ten-bundle index (`runs/README.md` or index file) — AFTER all 7 bundles.
- [ ] Selection-bias audit record (denominators explicit; no post-hoc
      reclassification; missing/inconclusive counted as failure).
- [x] Fresh adversarial review of the P5 tranche done (0 CRITICAL; 1 HIGH
      digest-mislabel + 1 MEDIUM control differential RESOLVED in the
      re-bundle 50608837239 at c7bc9ef; docs/evidence/213.md carries the
      record).
- [ ] Re-bundle committed; PR checks on final head; squash merge with
      --match-head-commit; post-merge main CI watch.

### Discoveries (dispatch evidence)

- bash-4.3.30 builds OBTAINED on the runner (binary
  ea6ca97e6875f92cb7366c51feeda3429129d328dc502a81b3f9ec96691da277,
  statically linked, empty ldd closure); bash-5.1.16 likewise
  (6e52a8501e932bc3c5eca6f738b25c8222681eea6ca08c36f837008269534f2b).
  The build leg of P5 is therefore closed; only the run legs remain.

## Key decisions

- D1: M3 target set = 10 verified scenarios of which 3 are the already
  executed P1/P2/P3 bundles → 7 new ACCEPTED rows must be executed.
- D2: at least one accepted row must be a non-RCE family (SS-7 /
  diversity corollary carried from the M2 review refusal).
- D3: scenarios failing to build/obtain are recorded `X-BUILD` etc. in
  the ledger and replaced; never approximated. Denominator rules of the
  audit count them as non-defenses.
- D4: KVM dispatch follows the CI-quota protocol: one lane at a time,
  no duplicate/diagnostic dispatches; watch via `gh run watch
  --exit-status`, Job logs via `gh run view --job <id> --log`.

## Discoveries

- (2026-12-20) runs/ currently holds issue209-report.json,
  issue210-report.json (the REFUSED Gate-2 attempt — it does not count
  toward executed bundles), issue212-report.json (4 scenario legs).
  Count of distinct executed scenario families: P1, P2, P3 = 3 → 7 new.
- NVD HTML pages do not render through the retrieval client (M0 note);
  SS-1 uses KEV feed + upstream fix record + OSV/GHSA + Vulhub.

## Security impact / invariants

INV-013 (honest evidence classification), INV-014 (no silent
downgrades of enforcement claims), INV-015. No Sovereign runtime code
changes planned in M3; all work is harness lanes + pinned artifacts +
evidence. Adversarial experiments target only the disposable hosted-KVM
lab. No publication channel is opened (M5 excluded from this phase).

## Verification

- Pins: existing pattern `tests/kvm/test_p2p3_pins.py` extended per new
  scenario (`cargo test` runs these + py harness tests on KVM lane).
- Acceptance: each scenario's bundle reports vulnerable + control legs
  with host-observed oracles, mirroring issue_212 leg semantics.
- Local: `just check`, `just deps`, `cargo test --locked --workspace`.
- CI quota protocol respected on every dispatch.

## Rollback

No runtime authority or persistent state is introduced; guest images
are rebuilt per dispatch from pinned inputs. Rollback = git revert of
the lane commits; ledger is append-only so rollback adds superseding
rows, never rewrites history.

## Outcome

(pending — filled at completion)
