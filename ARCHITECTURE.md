# Architecture

Proposed, not implemented. Read ADR-0001 through ADR-0004 and the threat model. MODIFY narrows the project to an authority/evidence contract and composition; it does not authorize building every roadmap component now.

## V0 data path

```text
client → bounded host ingress → per-instance vsock → hostile guest app/bridge
                                                      ↓ capability requests
external service ← connector / temporary credentials ← trusted host gateway
                                                      ↑
                                 host-owned instance and policy registry
```

Firecracker runs one minimal Linux guest, read-only root block backing and fresh explicit scratch. Do not attach a general external NIC, host filesystem passthrough or credential-bearing metadata service. Host ingress is a dedicated routed request channel, never arbitrary host socket forwarding. The guest bridge is untrusted compatibility plumbing. A Linux/KVM production runtime is distinct from a clearly DEGRADED local process adapter.

## Authority contract

Core semantics: workload principal, capability, operation, resource and constraints. Capability identifiers are names for host-authorized permissions; the guest knowing a name is not an unforgeable bearer grant. Deny missing/unrecognized identity, capability, operation, resource, constraint, version or policy. Do not freeze manifest syntax before issue 008/020. Do not invent a general policy language.

An instance record binds an opaque instance ID + generation to artifact digest, accepted policy digest, deployment revision, node identity, endpoint ownership and resource budgets. The host launch registry establishes this mapping; no guest-provided identity or CID alone is authoritative. Close stale endpoints on replacement/revocation, handle CID reuse, bind every connection/request to the current instance epoch. SPIFFE identities map through host-side attestation; broad Workload API access is never passed into the guest.

Gateway order: bound frame → bind host identity → parse canonical operation/resource → evaluate policy snapshot → obtain least-privilege temporary credentials → enforce connector limits → invoke exact upstream operation → constrain response → emit redacted result. Reject before DNS/connection/credential retrieval when authorization fails. Limits cover frame length, concurrent requests, timeouts, memory, retries, upstream effect budgets and per-workload fairness. TLS verification stays enabled. A policy error or external decider failure denies; no direct-network fallback.

The policy compiler's obligation is Authority(compiled P) ⊆ Authority(P). Adapter admission requires actual enforceable authority to be a subset of the separately accepted ceiling. Unsupported constraints are admission failures, not erased fields. If an operator explicitly permits a downgrade, the report must show the wider envelope and approval; a downgrade MUST remain inside the independently accepted ceiling, with a supported containment check, and cannot waive a required production invariant. UNKNOWN containment denies admission; broader authority requires a newly approved ceiling, not an ordinary control-plane override. Claims about upper bounds are conditional on service semantics and current upstream privileges.

## Connector boundaries

HTTP capability: exact service/account/port/method and a tested path/parameter/response contract; explicit credential injection location; default no redirects, no opaque CONNECT, no generic sentinel rewriting. DNS rebinding/IP literals/IPv6, Host/SNI disagreement, path encoding, request smuggling, reflection and callback destinations require negative tests. One path may still expose broad business authority: report it.

AWS: host-side role federation and authorized SigV4 signing, beginning with S3 bucket/prefix/operation constraints. Validate region/service and all signing variants or reject them. Never issue broad guest credentials or presigned authority without a separate capability design.

PostgreSQL: local guest compatibility endpoint forwarded through the constrained channel; external authentication and upstream roles. V0 does not parse arbitrary SQL to claim row/table containment. Report actual role privileges including ownership, functions, RLS and extension effects. Upstream enforcement is an explicit provenance field.

Reuse srt-proxy/Secretless where their documented contract fits; evaluate extensions before writing a second proxy. External Go/Node tools can be isolated providers; no Go implementation is added to the trusted Rust core by default.

## Control and build planes

V0 is single-node; no consensus protocol. Node verifies independently approved immutable policy ceilings and artifact references; control-plane proposals cannot redefine approval keys. Store rollback epochs outside guest scratch. Failure of identity/policy/connector/approval blocks new authority. Document in-flight commit/cancel behavior before implementing revocation. BuildKit/OCI/Sigstore provenance verifies artifact facts, never grants runtime authority.

Lifecycle is replace, not mutable repair. Immutable host backing is preserved, scratch destroyed, connections revoked, identity generation replaced. Data stores explicitly granted to the workload can retain attacker-written data; replacement is not database cleanup. Logs and response bodies are additional data paths with budgets and redaction.

## Provider semantic boundaries (design only)

| Boundary | Input/output obligation | Forbidden authority inflation |
|---|---|---|
| Runtime | digest, policy binding, resources → instance/endpoint/evidence | attaching undeclared NIC/mount/metadata identity |
| Connectivity | approved connector destination → constrained transport | giving guest VPC/tailnet membership |
| Identity | trusted instance facts → scoped standard identity | trusting guest identity strings |
| Secrets | authorized connector purpose → short-lived host credential | handing credential to guest or arbitrary destination |
| Ingress | declared route/budget → fixed guest app channel | open tunnel or management path |
| Artifacts | immutable OCI digest + verification policy → bytes/evidence | replacing digest with mutable tag |
| Policy | normalized authority + fixed context → decision/explanation | ignoring unsupported constraint |
| Observability | bounded redacted events → configured OTLP sink | arbitrary guest-selected exporter |
| Attestation | named measurement + freshness → scoped evidence | fake attestation or host-confidentiality claim |
| Control transport | authenticated proposal/epoch → checked node operation | implicit policy approval |

No generic Rust provider traits until two concrete implementations justify them (063). Native VPC, optional Tailscale and WireGuard remain host-side. Public core APIs use provider-neutral semantics; vendor identifiers stay in provider config. Kubernetes begins with an Operator/CRD; Terraform is an optional consumer of the canonical API. Fully self-hosted deployment must work without Sovereign SaaS.

## Analysis and observability

`sovereign prove` is a future reporting command, not proof by name. Separate declared authority, adapter enforcement, observed configuration, verification evidence, unknowns and residual channels. Never emit a single “secure” boolean. OTLP carries bounded structured traces/logs/metrics; audit includes workload, operation, resource, policy/adapter digest, decision/reason, epoch, timestamp and outcome, without credential/payload data by default.

## Approved grant scope and effect accounting

An approval binds more than artifact/policy bytes: it MUST bind the semantic policy/entity snapshot, schema/compiler version, enforcement/adapter version or approved version set, provider configuration, connector destination and account/resource namespace, credential-reference mapping, identity mapping, deployment grant ID and its replica/lifetime/budget ceilings. Any mutable lookup affecting semantics must be resolved into this approved configuration or controlled by a separately trusted authority explicitly named in the report. Credential rotation may change secret bytes within the approved account/scope; it cannot retarget an account or role silently.

Effect budgets belong to a deployment grant, not a disposable VM identity. The node MUST reserve approved replica/concurrency capacity and cumulative operation/cost budget durably across restart/replacement. A malicious scheduler must not reset counters by changing instance IDs or cloning the same approved deployment. Retry/idempotency semantics and admission reservations must prevent duplicate effects. V0 grants are bound to one node; cross-node grant reuse is denied until coordinated budget ownership is designed. Losing budget/epoch state fails closed; clocks alone cannot reset it. Revocation and approved renewal define when a new budget epoch begins. Claims about bounded business cost are limited to operations whose effect cost can actually be bounded; others are UNKNOWN. Issues 024, 048, 058 and 084 must attack replica/restart amplification and semantic-configuration substitution.
