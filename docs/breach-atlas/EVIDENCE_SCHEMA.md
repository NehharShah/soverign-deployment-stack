# Breach Atlas — evidence schema (M0/M1)

The vocabulary and integrity rules for experiment results, implemented
as `crates/breach-atlas` (outcome/evidence types with tests;
host-tested, no hardware required). A scenario result that never
became a bundle artifact is not evidence.

## Outcomes (experimental results)

`SUCCEEDED`, `FAILED`, `ALLOWED`, `DENIED`, `NOT_OBSERVED`,
`INCONCLUSIVE`, `UNAVAILABLE`, `NOT_RUN`

Semantics (AT-020 is a type guarantee since M1, from adversarial-review
corrections):

- **DENIED** is an authorization decision bound to a typed host-side
  instrument record. Only a GATEWAY EVENT carries a boundary verdict
  (the gateway is the enforcement point): `Decision::observed(&record)`
  derives the outcome AND the observedness from one gateway record and
  stores its SHA-256 digest (`sha2` pinned `=0.10.9`). A destination
  listener or canary entry is a downstream-EFFECT fact (arrival /
  triggering): it can never claim ALLOWED/DENIED (a listener that
  never saw the connection did not refuse it), it only digests into a
  token. The M0 `ObservationToken` gap is closed: there is no
  `bool`-attested constructor, the token's fields are private, its only
  constructor digests a typed record, AND the token (like the whole
  evidence enum) implements `Serialize` but deliberately NOT
  `Deserialize` — a guest-supplied string or wire payload cannot mint
  a token (pinned by compile-fail gates). No-instrument probes record
  `UNAVAILABLE`/`INCONCLUSIVE`/`NOT_RUN` via
  `Decision::unobserved(absence)` — never DENIED, never ALLOWED, and
  they carry no record digest. The wire format refuses any decision
  that claims observedness without a 64-char lowercase-hex record
  digest, that pairs observedness with any outcome other than
  ALLOWED/DENIED, or that carries a digest on an unexecuted outcome.
  Honest limits: (1) the types cannot distinguish a genuine host-side
  instrument from an in-process caller that fabricates a record —
  what they enforce, in the repo's standard API-boundary style, is
  that no public API — constructor OR serde — can express a self-report
  (`bool`/guest string) as an observation token at construction time;
  (2) wire parsing attests digest SHAPE and bundle SELF-CONSISTENCY,
  never authenticity: a decision parsed from wire bytes is an
  unverified claim until a verifier holding the instrument record
  recomputes the digest — `Decision::record_integrity(&record)` is
  that check — or until the bundle artifact's own digest chain
  verifies. The honest-status vocabulary and review remain the
  discipline on top of the digest binding.
- **INCONCLUSIVE** vs **NOT_OBSERVED**: the probe ran but the
  observation could not decide; the observation itself could not be
  performed.
- **UNAVAILABLE** vs **NOT_RUN**: a prerequisite was absent/unsupported;
  the step was never attempted because an earlier explicit gate skipped
  it. Neither is DENIED and neither is SUCCEEDED-controlled.
- **ALLOWED/DENIED** describe an operation through a boundary;
  **SUCCEEDED/FAILED** describe the exploit attempt itself. The pair
  uses disjoint vocabularies; a report that substitutes one family for
  the other is invalid (types are distinct in the schema crate).

## Evidence classes (confidence, orthogonal to outcome)

`VERIFIED` > `OBSERVED` > `DECLARED` > `UNKNOWN`

- **VERIFIED**: reproduced independently of the asserting agent —
  host-side instrument + replayable artifact (digest + instructions).
  Enforced since M1: the variant is loaded —
  `Evidence::Verified(VerifiedEvidence)` — and `VerifiedEvidence` is a
  private-field wrapper whose only constructor requires the whole
  replay chain (the observation token for SOME instrument record, a
  non-empty artifact digest and non-empty reproducibility
  instructions). A serialized bundle whose `ProbeResult` decision is
  not bound to the SAME instrument record the wrapped token digests
  cannot parse (`coherent()` is checked at deserialization), so a
  foreign/self-report token cannot ride along as verification, and the
  chain meter re-applies to wire claims (an empty artifact digest or
  replay refuses to parse). The token digest establishes bundle
  SELF-consistency; authenticity of either digest is recomputed by the
  verifier from the held instrument record (`record_integrity`) and
  the bundle's own digest chain (see the Integrity paragraph above).
- **OBSERVED**: a recorded instrument observation without the full
  independence chain.
- **DECLARED**: the agent/configuration asserts it; never upgrades to
  VERIFIED just because an agent wrote it.
- **UNKNOWN**: no evidence, honestly recorded (the #083 measurement
  rows on this workspace are exactly this).

## Mandatory bundle fields (one bundle per scenario-per-profile run)

scenario ID; verified CVE identity + source/advisory links with
retrieval dates; vulnerable and fixed version digests; deployment
configuration digest; effective capability-policy digest; baseline
profile letter; host/kernel/Firecracker versions; exploit-success
evidence (actual instrument records, not the payload text); attacker-
effect observations per probe; legitimate-functionality check results;
negative-control (fixed version) results; performance measurements when
applicable; runner commit SHA and execution environment; sanitized
logs; explicit limitations; failure reasons; reproducibility
instructions.

Integrity: the bundle commit records its own digest chain
(`bundle.json` + payload files, SHA-256 over sorted paths — the same
digest discipline the runner uses elsewhere, cf. `sha2` pinning in the
workspace `Cargo.toml` and #012 prepare digests). CI artifacts (7-day
retention) are convenient mirrors of the bundle, never the system of
record.

## Result/confidence orthogonality and aggregate rules

- A result is never marked VERIFIED solely because an agent asserted the
  bundle.
- Failed, skipped, unsupported and unexecuted scenarios are visible in
  every denominator: published counts separate
  researched/accepted/executed/reproduced/compatibility-failed.
- No universal containment percentage. Per-scenario tables with
  per-probe outcomes only; an aggregate becomes publishable only with
  its denominator, applicability rules, effect weights and limitations
  explicit and reviewed.

## Where the code lives

`crates/breach-atlas` — outcomes, evidence classes, effect-taxon
vocabulary (network, credentials, identity, filesystem, capabilities,
availability, functionality) and the ledger row model; all types
`#![forbid(unsafe_code)]`, closed parse vocabularies with
`deny_unknown_fields`, serde wire names pinned to this document's
SCREAMING_SNAKE_CASE vocabulary by test (query predicates returning
bool — `executed()`, `independently_observed()`, `coherent()` — are
observation queries, not the assurance-ordering conversions the repo's
API-boundary discipline forbids). The snapshot of probe-classes the
issue-018 gauntlet already covers remains the runner's synthetic
control; nothing in this crate claims KVM evidence.

## Counting basis (per review finding)

Public and internal counts are PER SCENARIO: one scenario may cover n
CVE IDs (P2 covers CVE-2021-41773 and CVE-2021-42013), and each
scenario's recorded outcome states WHICH CVE's documented behavior
actually reproduced (for P2: the incomplete-patch behavior vs the
CVE-2021-42013 completion). CVE-per-scenario mappings are 1:n and are
recorded in the ledger; they never multiply counts.
