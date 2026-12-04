# Sovereign

Sovereign is a research implementation of **host-enforced external authority**
for workloads that must be assumed compromised. When arbitrary code executes
inside an isolated workload, the question is no longer whether the guest can be
trusted. It is *which outside operations the attacker can still perform*, and
whether that bound was declared, inspected and actually held. Sovereign exists
to answer that question with evidence in an explicit status vocabulary, not a
green checkmark.

**Status:** pre-alpha research (version 0.0.1). This is not a production
runtime, not an isolation product, and not an agent-security library. The
bootstrap CLI demonstrates the authority workflow but cannot yet deploy
workloads. The guest-containment experiments execute on Linux/KVM hosts only.
Every claim below carries its recorded evidence status
([INV-014](SECURITY_INVARIANTS.md)): `ENFORCED` where host-side tests prove the
behavior, `OBSERVED` where a KVM fixture demonstrated it, `DECLARED` or
`UNKNOWN` where the evidence does not yet exist. Distinctions are not collapsed.

## Why Sovereign exists

Conventional sandboxing stops at workload boundaries:

- A container or VM with a NIC grants its workload the full network reach the
  NIC allows. After compromise, the attacker inherits that reach. Firecracker's
  own design delegates network filtering to the host; a microVM does not answer
  the question by itself.
- Ambient credentials (IAM roles, metadata services, mounted tokens) turn a
  breached workload into the identity attached to it.
- Permission systems and policy engines such as Cedar or OPA evaluate *what a
  request asks for*. They do not enforce *how the bytes reach the network*, and
  they cannot stop a compromised workload from quietly widening its
  environment: replaying instance IDs, spoofing bridge identity, or draining a
  broker credential through an allowed endpoint's response.
- Unikernels and minimal images shrink the attack surface. They do not make
  allowed APIs mean less. A capability that can create a payment can create a
  fraudulent payment even in a 5 MB guest.

The research question, formalized after a landscape review that falsified
several weaker variants of this thesis
([research verdict](docs/research/landscape.md#falsification-first)), is
**MODIFY**: compose Firecracker, an immutable guest, no general external NIC,
vsock, and a trusted host gateway, so declared capabilities are explicit,
deny-by-default, and testable, and so every security-facing claim carries an
honest evidence status. If an existing composition satisfies the same contract
without a new platform, the deliverable becomes reusable adapters and
specifications instead of a second proxy.

## Approach

The core decision is where authority lives. The guest is presumed hostile, so
no credential, identity string, policy judgment, or network route may originate
from it:

```
client ──> host ingress ──> per-instance vsock ──> hostile guest app + bridge
                                                        │ capability requests
                                                        ▼
external service <── connector / temporary credentials <── TRUSTED HOST GATEWAY
                          ▲
       host-owned: authority/policy registry, approval lock, grant budget
       ledger, identity registry, artifact digest store, evidence reports
```

The **only** path from the guest to the outside world is a bounded request
frame over its per-instance vsock endpoint. The trusted host gateway parses it,
binds it to host-established workload identity, evaluates it against a
host-owned policy snapshot, and only then obtains least-privilege temporary
credentials and performs the single modeled upstream operation. Concretely, the
gateway ordering is enforced so that a request is rejected *before* DNS
resolution, connection establishment, or any credential retrieval when the
authorization ancestors fail; a policy error or external decision failure
denies by default; there is no direct-network fallback path
([ENFORCED host-side](docs/evidence/014.md)).

Everything else follows from that placement: build artifacts (OCI digests,
cosign, SLSA provenance, SBOMs) can only verify *what* runs, never grant
*authority* ([INV-007](SECURITY_INVARIANTS.md)); approval of a policy ceiling
is separated from ordinary deployment motion
([INV-006](SECURITY_INVARIANTS.md)); effect budgets persist at deployment-grant
scope across restarts and clones, so a malicious scheduler cannot reset an
accounting by changing instance IDs ([INV-005](SECURITY_INVARIANTS.md)).

## What is implemented

The trusted core is a Rust workspace with `#![forbid(unsafe_code)]` throughout.
Manifest of the primitives, each with its recorded evidence status in the
[release gates table](docs/release-gates.md):

| Primitive | State |
| --- | --- |
| Authority/evidence types, opaque capability names, claim scoping | ENFORCED host-side; API-level compile-fail gates prevent forged evidence states |
| Normalized authority graph, subset-verified policy compiler, revision diffs | ENFORCED host-side; property suite pins constraint-tightening monotonicity |
| Host gateway with deny-before-side-effect ordering; bounded vsock transport | ENFORCED host-side; OBSERVED in KVM suites (launch, vsock, ingress, outbound) |
| Restricted HTTP connector; S3 bucket/prefix/operation gate; PostgreSQL compatibility endpoint with effective-role verification | ENFORCED host-side with official-vector signing (AWS SigV4) and negative suites |
| Fail-closed external decision adapter; credential injection only into explicit approved locations | ENFORCED host-side; confused-deputy harness runs adversarial cases |
| Vault-scoped credential leases under explicit TTL/approval | ENFORCED host-side ([evidence 029](docs/evidence/029.md)) |
| Deployment-grant budget ledger: durable reservations, idempotent tokens, fail-closed leases | ENFORCED host-side; modeled in TLA+ and property/fuzz suites |
| OCI digest-only ingestion, cosign verification-policy evaluation, SLSA provenance allow-lists, SPDX SBOM association | ENFORCED host-side; absence of verification evidence denies |
| Identity: SPIFFE-style host-facts SVID mapping, OIDC web-identity federation broker, instance-binding ledger | ENFORCED host-side; guest identity strings are never trusted ([INV-010](SECURITY_INVARIANTS.md)) |
| Private-connectivity policy (Tailscale optional) and native-VPC alternative provider consuming the same approved policy | ENFORCED host-side; provider replaceability pinned ([INV-015](SECURITY_INVARIANTS.md)) |
| OTLP telemetry emission policy with no redirect or fallback surface; single collector bound at construction | ENFORCED host-side |
| Single-node deploy gate, lifecycle replace operations, `sovereign prove` authority-report renderers (human + versioned JSON) | ENFORCED host-side via library and integration tests |
| Guest image recipe (read-only root), guest bridge, Rust transport harness, jailed Firecracker fixtures | OBSERVED on KVM for launch, transport, replacement, eviction, persistence and revocation suites |
| End-to-end post-RCE containment demonstration (real PHP RCE, retained allowed capability, 26 denial probes) | OBSERVED in the KVM suite ([evidence 018](docs/evidence/018.md), [062](docs/evidence/062.md)); consolidated re-run pending CI |

`DECLARED`/`UNKNOWN` statuses in the evidence, including the 2026 CI-run
backlog (GitHub Actions minutes exhausted), are itemized in
[verification](docs/verification.md).

## What Sovereign does not do

- **No production isolation claim.** No version has completed the needed
  hardware verification round. See the release gates table for the 20-criterion
  status.
- **No guest escape prevention.** The threat model assumes the entire guest,
  including its kernel, is already attacker-controlled. The boundary between
  guest and host is what the project studies; confidentiality/integrity inside
  a compromised guest is not promised anywhere.
- **No runtime deployment path yet.** The CLI implements `init`, `dev`, and
  `learn`. Deployment, policy approval, and `prove` exist as library semantics
  and pinned test suites, not as CLI commands.
- **No confidential computing against the host.** A malicious host operator
  remains outside the model.
- **No general policy language.** Policy is a subset-verified compiled
  envelope, not free-form expressions; unsupported constraints are admission
  failures, never silently dropped.
- **No formal verification beyond bounded artifacts.** A Kani feasibility spike
  covers one bounded fragment; a TLA+ model covers the grant lifecycle within
  recorded bounds. Neither certifies the implementation.

## Quick start

Prerequisites: any Unix-like host with a C toolchain and Rustup. Network access
to crates.io. No live services are needed for the bootstrap; KVM/`/dev/kvm`
stuff below requires Linux x86_64.

```sh
git clone https://github.com/NehharShah/sovereign-deployment-stack.git
cd sovereign-deployment-stack
./scripts/setup.sh              # install pinned toolchain (rustup) and helpers
export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"

just check                      # format, Clippy, workspace tests, rustdoc, docs build
just deps                       # cargo-deny (licenses, sources, bans) + RustSec audit

cargo run --locked -- --help
```

`just check` succeeds with no live services. On this development host the
workspace currently executes 634 unit/library tests and 552 integration tests,
with 68 compile-fail (rustdoc) API gates recording on top; execute
[verification.md](docs/verification.md) for the per-category commands. Names
and counts drift; the commit that produced an evidence document is the record,
not the README.

### The candidate-policy walk-through

The one complete end-to-end example today is the bootstrap authority workflow.
`init` detects application metadata, emits a candidate capability *document*
for human review (never a policy, never a granted action; the confirmed file is
untouched), `dev` runs the explicitly DEGRADED local isolation adapter and
prints every concrete production difference, and `learn` prints an OBSERVED
development-usage report with provenance.

```sh
$ cargo run --locked -- init examples/app/package.json
{"schema_version":1,"state":"unreviewed-candidate","requires_human_review":true,
 "detected":{"metadata_kind":"package-json","name":"payments"},
 "workload_hint":"payments",
 "unknown_dependencies":["bcrypt","pg"],
 "approved_capabilities":[]}

$ cargo run --locked -- dev
status: DEGRADED
isolation: local dev adapter (degraded; production equivalence not claimed)
difference[kernel-boundary]: production: guest kernel isolated by KVM; dev: processes share the host kernel
difference[vmm-jail]: production: firecracker under jailer with dropped privileges; dev: no VMM, no jail
difference[root-image]: production: read-only digest-pinned root image; dev: host filesystem with developer privileges
...
```

`init` writes no files by construction; `dev` refuses production fallback; the
learned report starts from an empty observation set and claims neither
completeness nor permission. Wire format and refusal semantics have regression
tests in [verification.md](docs/verification.md) rows.

### Containment experiments need Linux KVM

Real guest fixtures require a disposable Linux x86_64 host with `/dev/kvm`,
cgroup v2, and root for the jailer (not your daily driver, not production),
because the KVM suite launches real Firecracker VMs and simulates guest
compromise:

```sh
just prepare-kvm
sudo env SOVEREIGN_KVM_TEST_HOST=1 just test-kvm
```

The suite demonstrates the issue-18 containment workflow: a real PHP RCE is
injected into the guest, the attacker retains exactly one approved capability,
and the fixed denial probes (secret surfaces, network bypass, persistence)
execute against the running VM with `unshare --net`, proving real network
denial rather than asserting it. Missing KVM prerequisites fail the run
explicitly; skipping a guest fixture in CI is an error, not a "PASS".

## Adversarial testing and attack matrix

The [attack matrix](docs/security/attack-matrix.md) maps 20 attack classes to
the exact suites, guest-fixture counts, and invariant IDs that cover them: raw
guest socket bypass, credential reflection, CID/instance-identity spoofing,
metadata-service retrieval, approval-peak replay, budget-amplification on
restart, OIDC replay, admission-window races.

Reproducing an experiment from CI means checkout of the tagged commit, a KVM
host with the documented preparation steps, and running the suite command on
the right target: KVM targets can be reproduced from
[verification.md](docs/verification.md) rows.

## Project maturity and honest limitations

The bootstrap research is deep but narrow. To calibrate expectations:

- **Single-node V0.** No consensus protocol; cross-node grant reuse is
  explicitly denied until coordinated budget ownership is designed.
- **Trusted host gateway concentration.** The threat model names this
  explicitly: a compromised gateway exposes the union of held credential
  authorities. Per-instance least-privilege credential workers are the planned
  mitigation, not a current guarantee.
- **Policy subset larger than support.** The subset gate guarantees
  `Authority(compiled) ⊆ Authority(source)` for typed resources the models
  cover; scenarios beyond the modeled connectors (HTTP constructor semantics,
  arbitrary SQL semantics, exotic reference flags) remain UNKNOWN, stated in
  the [SCIM/connector boundary doc](docs/enterprise/integrations.md).
- **The CI story is currently degraded.** GitHub Actions billing exhaustion
  means main-branch CI has been failing with a 0-step quota signature; local
  `just check` / `just deps` on the recorded commit are the trusted gates. See
  the readiness report.
- **Bootstrap ≠ implemented guarantees.** The architecture documents describe
  the target design (normative requirements) separate from the evidence
  vocabulary that describes what is true on a given commit. Do not read
  `ARCHITECTURE.md` design paragraphs as runtime guarantees; the invariant
  [traceability table](SECURITY_INVARIANTS.md) and evidence files are the
  record.

## Documentation

| Start from | For |
| --- | --- |
| [docs/README.md](docs/README.md) | Full documentation map (everything else below is indexed there) |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Component-level architecture, data flow, boundaries |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Attacker model, trust boundaries, residual risk, evidence vocabulary |
| [SECURITY_INVARIANTS.md](SECURITY_INVARIANTS.md) | The 15 normative invariants (INV-001..INV-015) with the test/attack traceability table |
| [docs/verification.md](docs/verification.md) | Test taxonomy, exact commands, per-category evidence, CI behavior |
| [docs/release-gates.md](docs/release-gates.md) | The 20 first-release verification gates and their recorded statuses |
| [docs/security/attack-matrix.md](docs/security/attack-matrix.md) | Attack classes, suites, fixture counts and enforcement evidence |
| [docs/adr/README.md](docs/adr/README.md) | Architecture decision records (accepted decisions, alternatives, gates) |
| [docs/research/landscape.md](docs/research/landscape.md) | The landscape collision review and the falsified-thesis ledger |
| [docs/enterprise/integrations.md](docs/enterprise/integrations.md) | Identity, secret, artifact and deployment integration boundaries |

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) for the repository-specific workflow.
Security-sensitive contributions default to `#![forbid(unsafe_code)]`, fail
closed, and carry fresh adversarial review before merging. The backend
maintainers PR gate keeps CRITICAL/HIGH review findings open until resolved or
explicitly accepted.

## Security disclosures

[SECURITY.md](SECURITY.md) describes the private vulnerability-reporting
channel. Do not open issues with exploitable content, credentials, or customer
data. Public design discussion is welcome; actionable reports go to the private
flow only.

## License

[Apache License 2.0](LICENSE). Copyright and third-party notice conventions
are in the license file.
