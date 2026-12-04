# Independent adversarial release review

Work item **082** (issue #83). Two INDEPENDENT fresh reviewer contexts
(no implementation reasoning shared): an evidence auditor (challenged
the declared-vs-enforced chain across docs/verification.md, the six
newest evidence files, the matrix corrections, THREAT_MODEL.md and
SECURITY_INVARIANTS.md, re-executing representative acceptance
commands) and a bypass hunter (attacked the actual code of the
supply-chain scanner, the attack-matrix aggregator, the #077-#080
property/fuzz suites and the Kani spike with executable repros). Base:
origin/main eaf6a58. Findings merged by id; every resolution re-verified.

## Findings, severity, evidence, disposition

### R1 HIGH — a fabricated executed-count in release evidence

**Evidence:** docs/evidence/077.md:54 claimed "197 regression shapes";
tests/issue_077.rs's regression_corpus() contains exactly 8 named
shapes ("197" appears in no commit ever, `git log -S 197` empty).
The AT-020/INV-014 evidence-dishonesty class. **Disposition:** RESOLVED
— the evidence corrected to the real 8-shape enumeration with the
per-shape assertion semantics.

### R2 HIGH — the suite's own text contradicted its behavior

**Evidence:** two dead assertions: the release replay loop asserted
only the over-frame branch, and the manifest-overflow case ended in the
tautology `assert!(parse.is_err() || parse.is_ok())` (true under any
parser behavior); the fuzz failure path discarded the reproducing
input (`let _ = (seed…, input)`) while the docs claim it is recorded.
**Disposition:** RESOLVED — every corpus shape now carries its own
decidable named-class assertion (the escape hatch arm panics on an
unwired shape), the tautology now pins the concrete refusal, and the
fuzz asserts embed seed/iteration/input in every failure context.

### R3 HIGH — a vacuous "monotonicity" property (self-referential arithmetic)

**Evidence:** tests/issue_079.rs property 1 computed `loose = v <= L`
and `tight = v <= L-1` from the same integers, then asserted the
unsatisfiable difference — 0.00s runtime, green under ANY mutation of
src/graph.rs / src/compile.rs. **Disposition:** RESOLVED — the property
now drives the REAL production path (CompiledPolicy::compile + the
cidar authorizer evaluation of the 022 harness shape) at both boundary
values against the declared limit AND against a genuinely TIGHTENED
manifest (the limit substituted in the source, uniqueness-asserted);
a mutation of the compiler's comparison semantics now fails it.

### R4 HIGH — four bypass shapes across the supply-chain pins

**Evidence (each demonstrated with a port of the scanner or a live
`cargo metadata` probe):** (a) a section header with a trailing comment
desynchronized the header classifier, hiding following entries; (b)
`[target.'cfg(unix)'.dependencies.<dep>]` and
`[workspace.dependencies.<dep>]` child tables were never classified;
(c) a symlinked `.cargo -> /outside` left the override scan clean while
cargo honored the redirected registry; (d) the deny.toml record parser
missed `id="RUSTSEC-…"` (no space) and counted a quoted id inside a
comment as a record. **Disposition:** RESOLVED in tests/issue_081.rs —
comment-stripped header classification, family-token-based
section/child-table routing ([workspace.dependencies.*],
[target.'cfg(..)'.dependencies.*], [dependencies.*] in entry AND child
forms), the git-source check made spacing-insensitive over ALL eight
manifests (the out-of-workspace spike included), symlinked `.cargo`
(refused outright: a committed symlink of that shape is the surface
itself), both `config`/`config.toml` spellings, `[patch.]`/`[replace]`
refused in any dotted position, and the deny.toml id extraction
comment-stripped and spacing-insensitive — each shape added to the
canary suite.

### R5 HIGH — the attack-matrix corrections dropped an enforced invariant / linked a phantom one

**Evidence:** (a) AT-019's INV-012 drop removed the row's only real
authority-inflation denial — tests/issue_069.rs's require_parity
refusals ARE INV-012 semantics, invisible to both authorities only
because 069's artifacts never declared the number; and the first
linkage accepted self-prose as a declaration channel (the aggregator's
own docstring linked AT-008/INV-010 with zero enforcing suite).
**Disposition:** RESOLVED — SELF (the harness) is removed as a
declaration channel (the matrix then honestly FAILED until corrected),
AT-008's INV-010 dropped (identity/CID-spoof enforcement lives on
AT-003's owners), and AT-019 restored to INV-012 with a truthful
declaration in tests/issue_069.rs's header. The AT-016/AT-017 drops
were re-verified as correct: for AT-016/INV-008 and AT-017/INV-004
neither authority has any owner-side linkage (the inventory rows
INT-008={012,044-047} and INV-004={008,019-022,038} are disjoint from
those rows' owners, and no owner artifact declares either), while
AT-016/INV-007 (the row's other invariant) links through the inventory
(050-054,067) as intended.

### R6 HIGH — the consolidated matrix leg has no working execution vehicle

**Evidence:** every CI job at HEAD fails at startup (billing:
"The job was not started because recent account payments have
failed..."); the 084 evidence marks the consolidated hardware leg
UNKNOWN with the CI KVM job as declared execution vehicle. Not a
doc falsehood; a release-blocking environment condition. **Disposition:** RECORDED (cannot be resolved in-repo): the review document is the
explicit record; the release claim stays at DECLARED/UNKNOWN for every
hardware leg until the Actions billing is restored by the maintainer
(or an authorized environment executes the leg). Out-of-scope-by-
necessity acceptance is NOT claimed by this review; the condition is
surfaced for maintainer action.

### R7 MEDIUM — the attack-matrix guest verdict was returncode-only

**Evidence:** a suite exiting 0 with ZERO executed tests (or failing
open on absent hardware with no skip vocabulary — the disclosed
aliased-skip limit only covers a subset) would still report
guest-executed. **Disposition:** RESOLVED — the leg now parses the
suite's reported unittest count ("Ran N tests") and requires N >= 1;
a zero-test or non-unittest runner fails the matrix with the
GUEST-LEG-FAILED fragment.

### R8 MEDIUM — a stale report could survive a failed run

**Evidence:** on an early linkage failure the report file was untouched,
so a previous OBSERVED-ON-HARDWARE/GUEST-LEG-FAILED fragment (different
matrix digest) survived unchanged. **Disposition:** RESOLVED — every
run invalidates the report at start (RUN-IN-PROGRESS) and every
terminal state writes its own fragment (LINKAGE-FAILED / UNVERIFIED-
WITHOUT-HARDWARE / OBSERVED-ON-HARDWARE).

### R9 MEDIUM — scan-scope and regex gaps

**Evidence:** the skip-mechanics scan was non-recursive (nested
modules escaped the "whole tests/kvm directory" claim); the INV id
vocabulary regex had no digit boundary ("INV-0065" declared INV-006).
**Disposition:** RESOLVED — recursive scan (pycache processed away:
binary, not .py) and the group-level digit boundary.

### R10 MEDIUM — a stale taxonomy count

**Evidence:** docs/verification.md's KVM HARNESS row claimed 44
hardware-independent checks; the same command (unittest discovery,
now including the #084 corpus) runs 57. **Disposition:** RESOLVED —
corrected to 57 (verified by execution).

### R11 LOW — stale normative wording

**Evidence:** THREAT_MODEL.md called the implemented-and-enforced
budget-persistence obligations "design obligations, not implemented
guarantees"; the root Cargo.toml chrono comment implied the feature
flag keeps chrono out of the lockfile (deny.toml's measured record
says it does not); a broken doc-comment marker in the Kani spike.
**Disposition:** RESOLVED — threat model distinguishes the
implemented budget semantics floor from the remaining design
obligations; the Cargo.toml note now matches the measured record and
names the live control; the comment marker repaired.

### R12 INFO — disclosed residual limits (recorded, accepted as limits)

**Evidence:** the aggregator docstring/plan/evidence disclose the static
scan's scope; the Kani spike's own disclosure covers its proof domain.
The residual classes as the reviewers demonstrated them:

- The skip-mechanics scan is static: runtime-aliased dispatch
  (demonstrated) remains a review-level residual, disclosed in the
  aggregator, plan and evidence.
- The Kani cryptography: the shipped proof harness backs variant A
  only (B/C's host-side exhaustive controls are the evidence); the
  080 evidence domain caveat (assume limit >= 1 vs the limit-0 rows)
  stands disclosed in the spike.
- Host-level CARGO_HOME config is environment outside the repository,
  disclosed rather than claimed scanned.
**Disposition:** DECLARED (these are recorded residual limits with
their owner documentation, not unresolved enforcement claims).

## Commands the reviewers executed (verification surface)

- All six newest suites' acceptance commands re-run green
  (077 4/4, 078 4/4, 079 5/5, 080 3/3, 081 8/8, 084 2/2);
  `python3 tests/kvm/issue_084.py --host-checks` 20/20 rows; corpus
  13/13; bare invocation honest exit 2; `./scripts/dependencies.sh`
  exit 0; doc-tests 68; UNIT 3; integration 540/0 at the review baseline (544/0 after the review's own fixes landed) — counts match the docs of their respective commits.

## Round 2 (resolution verification) and the residual-it-fix round

The bypass hunter re-verified all 12 dispositions (11 RESOLVED-VERIFIED,
R6 RECORDED) and found four further shapes, resolved the same way:

- U1 MEDIUM — `just check` was RED on the staged tree (a
  clippy::unnecessary_cast in the new 079 property) contradicting the
  recorded green claim. RESOLVED (cast dropped; clippy green).
- U2 HIGH — QUOTED Toml header keys (identity-equal to their bare
  spelling) re-opened the exact-pin and patch/replace arms
  (["dependencies"] IS [dependencies]). RESOLVED — segments de-quoted
  before classification; quoted-spelling canaries added.
- U3 MEDIUM — whitespace variants persisted: a tab-semantics git dep
  eluded the space-only flatten (RESOLVED: all whitespace stripped) and
  single-quoted / unicode-escaped RUSTSEC records eluded the id
  extractor (RESOLVED: both quote spellings scanned and the \u002d
  unescaped).
- U4 LOW — case-variant `.Cargo` on case-insensitive hosts (RESOLVED:
  name matching is now case-insensitive for the .cargo/config surface).
- The R7 residual (a no-op test body satisfies "Ran 1 tests") stands
  WITHIN the disclosed static-analysis limit: no runtime behavior of a
  guest suite can be asserted from its repository text; the honest
  scope statement remains.

## Closure gate

At the time of writing: R1-R5 and R7-R11 are RESOLVED with re-executed
verification; R6 is RECORDED as a release-condition requiring
maintainer action (Actions billing) — the release claim set remains
honestly scoped (hardware legs UNKNOWN, no enforced claim is made on
them). No unresolved code-level HIGH/CRITICAL remains.

Classification (INV-014): the review itself OBSERVED (reviewers
executed the commands); resolutions VERIFIED by executed tests; the
CI-billing condition RECORDED; the residual limits DECLARED.
