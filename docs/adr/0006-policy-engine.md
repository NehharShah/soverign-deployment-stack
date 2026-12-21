# ADR-0006: Gateway policy engine — Cedar selected, OPA obligations documented

Status: accepted direction; engine integration unimplemented and gated on later
milestone issues. Date: 2026-11-20. Issue: 021. Invariants: INV-001, 004, 005, 011,
012, 014. Supersedes the open question in ADR-0003, whose condition — "issue 021 must
compare OPA with deterministic input, error and analysis tests before shipping the
engine" — this decision discharges with executable evidence in
[docs/evidence/021.md](../evidence/021.md).

## Decision

Select **Cedar** (`cedar-policy` 4.15.0, embedded in-process in the trusted Rust
gateway) as the authorization engine for the Sovereign gateway path. Keep **OPA**
(v1.22.4) as the documented alternative for operators with existing Rego estates; an
OPA integration, if ever requested by an issue, must carry the obligations listed
below. No engine enters the core in issue 021 itself: this decision only selects the
candidate and records why, per ADR-0003's MODIFY verdict (compose existing tools).

## Evidence basis (measured, not assumed)

Both engines were run over one shared 15-case corpus derived from the authority model
(#8/#19/#20), with identical final decisions required for every case, three
determinism passes per engine, and fail-closed mapping for engine exceptions.

- **Both engines agreed on all 15 final decisions** (3 allow, 12 deny), deterministically
  over three passes each. Boundary limits were honored identically (64/4096 bytes).
- **The decisive divergence:** an unknown extra context attribute (`backdoor`) was
  **silently ignored by Rego** — the first evaluation run returned `allow` — while
  Cedar's schema structurally **rejects the context as an error**, failing closed to
  deny. The Rego policy had to add an explicit closed-shape check to reach the same
  decision. In Cedar, closed-world request shape is a structural property; in OPA it
  is the policy author's obligation on every policy, forever. For INV-005 (fail
  closed) and INV-011/012 (no silent broadening), structural enforcement is
  categorically safer for an authority gateway.
- **Error taxonomy:** Cedar distinguishes evaluation errors (5 cases: undeclared
  action, wrong type, missing attribute, unknown extra attribute, unavailable
  context) from denials; OPA presents explicit denials (via `default`) where the
  query is undefined. The gateway must not conflate these classes: the harness maps
  both to deny, and records the observation honestly per case.
- **Forbidden IO:** Cedar cannot express a network, file or clock call — the probe
  policy fails to parse. OPA can execute `http.send` at evaluation time; rejection
  requires a restricted capabilities file, which the harness generates and enforces
  executably (evaluation policy accepted, `http.send` policy rejected). With OPA the
  capability restriction is a deployment obligation, not a property of the language.
- **Rust embedding:** Cedar evaluates in-process as a Rust crate (the evaluation
  harness is itself the proof). OPA has no native Rust embedding: subprocess
  (`opa eval`, measured) or WASM (bundle built, `sha256 07682095…`, ~55 KiB; loading
  it requires a WASM-runtime dependency in the trusted core — measured as UNKNOWN,
  not adopted).
- **Analysis:** Cedar's validator executably rejects a schema-violating policy
  (strict mode); Cedar's decidability is an upstream-documented property (DECLARED
  here, cited not proven). OPA provides parse-time checks but no equivalent
  termination/decidability analysis for general Rego; general policy containment
  remains UNKNOWN and must never be reported as safe (ADR-0004).
- **Explainability:** Cedar reports the matching policy per decision; OPA's
  `--explain full` produces a full evaluation trace (sample retained). Both are
  sample observations.

## OPA obligations (if a future issue requests OPA)

1. Restricted capabilities files MUST gate every policy load and eval; the
   unrestricted default can execute network IO in-policy.
2. Every policy MUST enforce closed-shape request context explicitly; Rego's
   default is to ignore unknown attributes.
3. Deployment is subprocess or WASM; WASM adds a runtime dependency (e.g.
   wasmtime) to the trusted core and its own review.
4. Error classes (undefined, type mismatches) must be mapped deny-side by the
   gateway, never surfaced as distinct decisions.
5. `default` decisions must never convert a would-be error into a silent allow.

## Consequences

Issues after 021 that build gateway authorization compile the normalized authority
graph (#20) into Cedar policies and validate against a Cedar schema; the compiler's
obligation remains Authority(compiled P) ⊆ Authority(P) (INV-011) with UNKNOWN
containment checks denying admission (ADR-0004). OPA remains an INTEGRATE-class
alternative (ADR-0003) with the obligations above. Neither engine's evaluation is
claimed as runtime enforcement until the KVM gateway issues wire and test it.

## Alternatives considered

- **OPA as primary:** rejected on the measured structural-enforcement gap (the
  `backdoor` case), the non-native Rust embedding, and the IO-capability burden —
  all three would have to be re-proven per policy, forever.
- **A bespoke policy language:** rejected by ADR-0003 outright; no new language.
- **Both engines behind one interface:** premature; no second implementation exists
  to justify a generic trait (ADR-0003, ARCHITECTURE's 063 note). The corpus and
  harness stay in the repository, so re-evaluating OPA later is cheap.
