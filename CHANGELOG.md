# Changelog

All notable changes to Sovereign are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims to
follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html) — but note
that version 0.x is explicitly pre-release research software and **no tag has
been published**. The release label remains a maintainer decision.

Status (INV-014): every claim in this file carries an evidence status recorded
in `docs/release-gates.md`; "VERIFIED" means host-side integration suites pass
on a named commit, not that a live deployment outage was recovered.

## Unreleased (0.x — pre-alpha, untagged)

### Added

- **Capability-scoped model inference and MCP access for an isolated agent**
  (#296): `src/agent_broker.rs` composes the existing exact-match connector
  specs with the grant budget — host-only tool catalog, fixed gate order
  (catalog → reflection → admission → reserve), replayed tokens refused
  (`DuplicateOperationToken`), settle-on-commit-only for occurred-but-uncharged
  exchanges, and a structurally opaque `OutputPayload` authority fence.
  Upstream retention and actual billing remain UNKNOWN/UNVERIFIED LIVE.
- **Policy revisions, revocation and safe rollback** (#294): the operator
  revision lifecycle over approved semantics — approve records counts at
  approval time, activation uses the recorded counts, widening review boundary,
  adapter forward-or-equal by name, rollback is a normal activation
  (`src/policy_revision.rs`).
- **Verifiable security-evidence plane** (#295): bounded telemetry's retained
  counterpart — a versioned closed-field envelope, run-scope correlation, an
  integrity anchor over all fields (tamper-evidence, not authenticity), and a
  standalone offline verifier (`src/evidence_envelope.rs`).
- **Multi-node grant ownership by fenced single-writer transfer** (#293):
  ADR-0007 plus a bounded TLA+ GrantOwnership model (strong: all invariants;
  weak: the 3-step double-spend counterexample) with the offline exhaustive
  mirror; cross-node reuse stays DENIED.
- **Runnable reference deployment** (#292): offline IaC limb and local-lane
  runtime limb (deploy/update/rollback over the #290 NodeDeployGate with the
  #291 identity fields) with honest cost/teardown/trust-boundary disclosures.
  Cloud reconciliation legs remain UNKNOWN/UNVERIFIED LIVE.
- **Live enterprise identity and brokered credential integrations** (#291):
  the RS256 compact-JWS `oidc_verify` layer feeding the #070 Authenticator
  policy gate, identity-configuration digests bound into the grant and deploy
  path, and the live Vault and SPIRE limbs — both OBSERVED on the CI lane
  (real disposable Vault 1.16.3 + PostgreSQL engine; real digest-pinned SPIRE
  1.9.6). AWS federation remains UNKNOWN/UNVERIFIED LIVE per the issue's own
  authorization boundary.
- **Executable single-node deployment and workload lifecycle reference** (#290):
  the offline limb (prepare → approve → deploy → status → replace → revoke →
  destroy) and the clean-host KVM run record.
- **Consolidated hardware release-gate evidence refresh** (#289) restored the
  KVM limb for the consolidated release-gate evidence.
- **Workload policy-as-code generator** (#357): `src/policy_generator.rs`
  parses a bounded, unique-key declarative spec (`workload` + `bounds`),
  derives the least-privilege resource envelope (never wider than the hard
  ceilings 64 KiB/60 s/1 MiB), re-validates at derivation time, and emits a
  provenance artifact carrying a sha256 digest of the spec — no spec content
  is ever echoed in a refusal.
- **Outbound credential-pattern blocking** (#358): `src/secret_egress.rs`
  detects OAuth bearer/token-shaped content, JWT-shaped material, known API-key
  prefixes and basic-auth payloads in outbound header values, wired into the
  connector admission path with a named `DenyClass::CredentialPattern`
  (fail closed before any dispatch; no effect, no echoed material). Body scans
  now also catch `Bearer <token>` and `key=<token>` shapes and bodies with
  invalid UTF-8, and multi-byte guest text no longer panics the scanner. A KVM
  lane (`tests/kvm/issue_358.py`) drives the refusal from a real guest over
  vsock. Encoded credentials are still not detected.
- **Violation alerting** (#359): `src/alerter.rs` emits bounded
  SIEM-compatible JSON feed records on policy violations (fixed field set,
  never carrying credential material) and builds the HTTPS webhook POST —
  localhost-only sink, refusal of empty/over-bound/control-carrying fields,
  no clock or freshness assumption. Connector refusals in the guest-transport
  fixture now raise one alert each, and a KVM lane (`tests/kvm/issue_359.py`)
  drives them from an exploited in-guest service.
- **Dockerfile-derived least-privilege egress rules** (#360):
  `src/egress_rules.rs` parses a bounded, strict Dockerfile (FROM/EXPOSE/RUN,
  first-only FROM, deduplicated ports) and derives the minimal host set
  from recognized package managers — fixed known registries only, unrecognized
  RUN lines recorded as UNKNOWN rather than invented; typed refusals that never
  echo the Dockerfile content.
- **HTTP-triggered sandbox execution service** (#355): the localhost-only
  `sandboxd` binary (`src/bin/sandboxd.rs`, `src/sandbox.rs`) that launches
  the jailed Firecracker microVM from the stack (`scripts/kvm/sandbox_launch.py`,
  the same digest-verified pinned assets and jailed-launch idiom as the #10
  harness), runs ONE untrusted snippet under a per-request policy, and streams
  the sandboxed output back as NDJSON over a chunked stream. Strict request
  parsing (unique keys, bounded depth), per-request policy envelope (hard
  ceilings: 64 KiB snippet, 60 s wall deadline, 1 MiB console), head validation,
  and fixed-status refusals that never echo user input. NO hardware limb has
  been observed: on non-KVM hosts the helper refuses honestly (503, class
  `hardware-prerequisites`) — this is a lightweight local single-node component,
  not a production path.
- **HTTP-triggered inference service** (#365): the localhost-only `inferend`
  binary (`src/bin/inferend.rs`, `src/inference.rs`) that serves
  `POST /v1/infer` — a bounded, strict prompt contract with a resource
  envelope and a custom egress-policy declaration (bare-hostname HTTPS
  allowlist, at most 8 hosts, validated at parse time and re-validated by
  the shared launch helper at launch time) — launches the same jailed
  Firecracker microVM and streams the sandboxed output back as NDJSON over
  a chunked stream. Strict parsing (unique keys, bounded depth), unknown-key
  refusal at any level, and fixed-status refusals that never echo user
  input. The launch remains networkless by construction: the egress policy
  is a validated, recorded declaration of what a live launch would
  constrain a guest to, NOT evidence of a live model call. NO hardware
  limb has been observed: on non-KVM hosts the service relays the helper's
  refusal as HTTP 503 (class `hardware-prerequisites`) — this is a
  lightweight local single-node component, not a production path.

### Changed

- **Typed grant request inputs** (#261): `GrantRequestInput` /
  `BindingPresentation` / `ReservationInput` replace the five
  `too_many_arguments` suppressions, with a compile-fail fixture for invalid
  field use.

### Fixed

- CI checks now include the TLA+ result and reject unexpected skips (#258);
  Python harness import failures are caught on PRs before hardware scheduling
  (#259); the GrantLifecycle model is replayed against the actual
  `GrantRegistry` (#260).
- Several dependency-bump PRs were merged while keeping honest evidence
  discipline: sha2 0.11.3 with hmac 0.13.0 and cedar-policy 4.16.0 (#269),
  vsock 0.5.5 (#268/#273), `setup-java` 6.3.0 (#266), `codeql-action` 4.39.7
  (#312/#313).

### Known limitations (unchanged)

- No production deployment path: `sovereign` implements `--help`, `--version`,
  `init` and `learn`. Runtime, deployment, and policy-approval commands are not
  implemented by design.
- Hardware legs (immutable-root, replacement, persistence, age, revocation,
  post-RCE containment) remain DECLARED/UNKNOWN pending a consolidated
  hardware round.
- Gate 2 (superiority against composed baselines) remains NOT PASSED.

## 0.x — pre-release

This project is pre-alpha research software. Version numbers are present for
bookkeeping only; no release has been published and none should be until the
release-gates table is fully green and the maintainer decides.
