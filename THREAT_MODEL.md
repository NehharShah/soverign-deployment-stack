# Threat model

Status: normative design; enforcement is not implemented. Research decision: MODIFY (ADR-0001). RFC 2119/8174 meanings apply to uppercase MUST/MUST NOT, SHOULD/SHOULD NOT and MAY. SHOULD deviations need written rationale and a visible downgrade.

## Attacker and assets

Assume arbitrary native code execution in the application, runtime, libc, guest userspace and guest kernel/unikernel. The attacker may be root, replace all guest-side bridges, forge requests/principal strings, replay frames, exhaust guest resources, manipulate clock/DNS input, and collude with an external server or another compromised guest. A malicious image and dependency are covered by this assumption. A signed image is not a trusted application.

Protect host integrity, other workloads, broker credentials, node identity keys, accepted authority ceilings, artifact/policy bindings, audit integrity and undeclared service operations. The attacker retains all explicitly granted operations, data readable by the app, ingress-response channels and writable stores. Confidentiality/integrity of data inside the compromised guest is not promised.

## Trust boundaries and TCB

| Boundary | Trusted for the claim | Hostile input / excluded trust |
|---|---|---|
| Hardware → node | CPU virtualization, firmware, host kernel/KVM, host administration, boot/patch process | V0 does not withstand malicious host operator or compromised hypervisor |
| Node → guest | Firecracker/jailer, host resource configuration, immutable backing files, per-instance endpoint ownership | Entire guest; no guest kernel or bridge trusted |
| Guest → gateway | Host endpoint/instance-generation mapping, bounded parser, authorization, quota enforcement | Claimed identity, CID, payload, path, headers, resource names |
| Gateway → connector → service | Connector semantics, TLS/DNS binding, service's actual authorization, credential provider | Redirects, responses, error messages, caller-controlled callback URLs |
| Control plane → node | Locally configured approval roots/ceiling, anti-rollback generation, verifier | Scheduler/control-plane proposals and mutable references |
| Build → deployment | Separately approved runtime policy; digest/signature/provenance verifiers | Source, Dockerfile, build output; build identity cannot approve production authority |
| Telemetry/ingress → outside | Redaction, exporter configuration, listener limits, sink ACLs | Guest log bytes; terminal escapes; high-cardinality labels; response bodies |

The V0 gateway is an especially sensitive deputy. Compromising it can expose credentials and the union of authorities it holds. Prefer separate per-instance or least-privilege connector workers/credentials; quantify shared failure domains. Merely writing Rust does not remove parser, logical or dependency vulnerabilities. No production claim is made until the attack suite and fresh review pass.

## Residual risk and maximum authority

- A payments-create capability can create fraudulent payments; an object-write capability can exfiltrate to that bucket. Restrict account, amount/budget, prefix, response size, concurrency and lifetime where feasible. Data flowing through allowed responses is not prevented by “no Internet.”
- A database role can invoke functions, triggers, extensions, COPY or ownership rights beyond naïve table labels. Inventory effective privileges and RLS behavior. Do not claim `orders.drop = NO` without testing the actual role and ownership graph.
- Upstream compromise or an allowed reflection endpoint can return injected secrets. Credential containment requires endpoint-specific assumptions and negative tests; generic redaction cannot prove it.
- Network denial includes IPv4/IPv6, link-local/metadata, DNS rebinding, host loopback, internal ranges, Unix FD paths and alternate devices. A service mesh, tailnet or VPC route is not authorization equivalence.
- Immutable root means the host does not persist guest writes to executable backing state. It does not stop a hostile kernel from changing in-memory instructions. Scratch may hold interpreted executable data despite `noexec`; replacement must discard it. Durable DB/object state may contain malicious data and outlive a VM.
- Revocation cannot undo committed effects. Bound new request admission by policy epoch/lease; specify in-flight cancellation/commit behavior and clock assumptions. Reconnects, retries and CID reuse must not resurrect old authority.
- Resource ceilings bound some abuse. Perfect availability, timing/covert channels, microarchitectural side-channel elimination, physical attack resistance and confidential computing against the host are out of V0 scope. Do not relabel these as “denied.”

## Control-plane compromise

INV-006 is a target with a precondition: authority ceilings and approval roots MUST be administered independently of ordinary deployment proposals. The node checks effective-policy inclusion, artifact binding, expiry and rollback generation before launch/update. If one administrator controls both approval keys and nodes, that administrator remains fully trusted. A remote control plane can still stop workloads, replay rejected proposals or deny service. Rollback/freshness need a persisted local epoch or separately trusted state; a signature alone is insufficient. Never label this implemented at bootstrap.

## Terms and evidence

“Isolated” names a boundary and excluded escapes. “Secretless” means selected broker-owned credential bytes are not intentionally delivered to guest-visible surfaces; it is conditional on endpoint behavior and does not remove authority. “Immutable” names host-enforced persistent state. “Attested” requires a named evidence producer, verifier, freshness, key chain and measured scope. “Confidential” against the host is unsupported in V0. “Secure” without a named invariant/threat scope MUST NOT appear as a guarantee.

Evidence states in SECURITY_INVARIANTS.md are per claim, not a total ordering or a green dashboard boolean. Every report records identity, artifact/policy digests, runtime/adapter version, assumptions, timestamps and test/model scope. Research and passing bootstrap CLI tests do not verify isolation.

## Validation

The [attack matrix](docs/security/attack-matrix.md) assigns tests to issues. All destinations in exploit fixtures MUST be locally controlled. No third-party systems are attack targets. An automated exploit must first demonstrate RCE, then attempt real forbidden operations and a real permitted operation. Lack of a tool in a guest is not proof that the operation is impossible.

## Approval-scope obligations

The approved tuple also includes policy/entity snapshot and schema/compiler semantics, adapter version, provider/account/resource and credential-reference mapping, identity mapping, grant ID, permitted node, replica ceiling and durable cumulative effect budgets. An ordinary controller cannot change these mappings while retaining an unchanged policy hash. Treat any separately administered mutable mapping as explicit TCB. A cloned/restarted VM does not receive a fresh budget: reservations/counters persist at deployment-grant scope, fail closed on loss, and must cover retries and concurrent admissions. Cross-node reuse is rejected in V0. A broader downgrade requires independent new ceiling approval; UNKNOWN subset checks or required invariant failures cannot be waived by ordinary deployment approval. Status, stated precisely: the durable cumulative-effect budget semantics ARE implemented and enforced (the grant ledger's linearized reservations, idempotent tokens and fail-closed leases — issue #44/#48 suites); the remaining approval-scope obligations are design obligations, not yet implemented guarantees.
