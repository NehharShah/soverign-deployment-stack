# Security invariants

Immutable IDs; never renumber or reuse an ID. Requirements below are design targets. Bootstrap implements none of the runtime guarantees. Normative language follows RFC 2119/8174. Each change must cite IDs, evidence scope and explicit downgrades.

## INV-001 — Assume guest compromise

Security claims MUST remain valid if arbitrary code execution exists inside the workload.

This includes compromise of:

- application
- language runtime
- libc
- guest userspace
- guest OS kernel
- unikernel

depending on runtime.

---

## INV-002 — No ambient external network

Production workloads MUST NOT receive unrestricted external network authority by default.

Networking must be explicitly granted or mediated.

---

## INV-003 — No unnecessary credentials inside guest

Long-lived service credentials MUST NOT be placed inside:

- environment
- filesystem
- process arguments
- standard application configuration
- guest-visible metadata

when brokered access is practical.

Any exception MUST be represented as a security downgrade.

---

## INV-004 — Explicit authority

Every externally meaningful operation available to a workload SHOULD map to explicit declared authority.

Prefer semantic capabilities over generic network access.

---

## INV-005 — Fail closed

Failure of:

- identity mapping
- policy evaluation
- gateway
- decider
- capability lookup
- connector authorization

MUST NOT increase authority.

---

## INV-006 — Control plane cannot silently broaden authority

A compromised control plane SHOULD NOT be able to silently grant capabilities beyond the policy accepted by the enforcement node.

Document residual trust carefully.

---

## INV-007 — Build plane does not grant runtime authority

Source/build configuration and runtime authority MUST be separate concepts.

A compromised build pipeline should not automatically define production privileges.

---

## INV-008 — Immutable executable state

Production executable/root state SHOULD be immutable.

Writable state MUST be explicit.

Scratch state SHOULD be disposable.

---

## INV-009 — No ambient metadata credentials

Guest workloads MUST NOT rely on cloud metadata endpoints for broad credentials.

---

## INV-010 — Host-established identity

Workload identity MUST be derived from trusted host/runtime state.

The guest MUST NOT self-assert a more privileged identity.

---

## INV-011 — Policy monotonicity

Conceptually:

Authority(CompiledPolicy(P))
⊆
Authority(P)

Compilation/integration MUST NOT silently broaden policy.

This applies especially to provider adapters.

---

## INV-012 — Integration without authority inflation

Infrastructure integration MUST NOT widen workload authority beyond the Sovereign policy.

Example:

Declared:

`POST /v1/payment_intents`

MUST NOT silently become:

"TCP access to all Stripe endpoints"

while being reported as equivalent enforcement.

---

## INV-013 — Explainability

Authorization decisions MUST be explainable via:

- workload identity
- capability
- operation
- resource
- policy decision
- enforcement adapter
- timestamp/result

without logging secret material by default.

---

## INV-014 — Honest security status

Security properties MUST be classified as appropriate:

- PROVEN
- VERIFIED
- ENFORCED
- OBSERVED
- DECLARED
- DEGRADED
- UNKNOWN
- UNSUPPORTED
- FAILED

Never collapse all states into a misleading boolean.

---

## INV-015 — Provider replaceability

The core authority/security semantics MUST NOT require:

- AWS
- Kubernetes
- Tailscale
- Vault
- Datadog
- a Sovereign SaaS control plane

A deployment MAY integrate these.

They MUST NOT define the core security model.

---


## Evidence vocabulary

These are orthogonal claim states, not increasing assurance scores. Reports may contain more than one state with separate evidence and scope.

| State | Required meaning |
|---|---|
| PROVEN | A named property proved under listed assumptions with a reproducible model/theorem, tool/version and bounds; never inferred from use of a verified dependency |
| VERIFIED | A specified check passed for an identified artifact/configuration/time; not proof for all executions |
| ENFORCED | A named active mechanism was established to apply the rule; evidence must name the enforcing component, including upstream DB role |
| OBSERVED | Behavior seen in a bounded trace/run; absence of observation does not deny authority |
| DECLARED | Desired authority in reviewed configuration, without claiming implementation |
| DEGRADED | Active enforcement is weaker than declaration; report the actual reachable superset and reason |
| UNKNOWN | Insufficient evidence, unavailable analysis, unsupported comparison or stale evidence |
| UNSUPPORTED | Required mechanism/property absent for this adapter/runtime; MUST block production admission if required |
| FAILED | A check or invariant was violated; include reproducible counterexample |

## Traceability

| Invariant | Primary blocking issues | Counterexample to require |
|---|---|---|
| INV-001 | 010–018, 084 | Root in guest bypasses bridge and sends raw frames |
| INV-002 | 011, 016, 018, 031 | IPv6, metadata, DNS, internal scan, alternate route |
| INV-003 | 028–034 | Reflected credential recovered from allowed endpoint |
| INV-004 | 008, 019–022, 038 | Raw socket silently replaces semantic permission |
| INV-005 | 014, 025, 027, 048 | Timeout/restart/malformed input permits operation |
| INV-006 | 024, 048, 058, 074 | Unapproved policy broadening/replayed ceiling accepted |
| INV-007 | 050–054, 067 | Signed artifact grants runtime privilege |
| INV-008 | 012, 044–047 | Root write persists or scratch reused after replacement |
| INV-009 | 018, 031, 034 | Guest gets node IAM credentials through any metadata route |
| INV-010 | 014, 023, 064 | Guest principal/CID reuse obtains another identity |
| INV-011 | 020–022, 043, 079 | Compiled/adapted policy allows outside source envelope |
| INV-012 | 037, 041, 043, 063 | Network-only adapter reported equivalent to semantic rule |
| INV-013 | 025, 065 | Missing decision context or credential in logs |
| INV-014 | 009, 039–041, 056 | Mock/KVM skip labeled verified production isolation |
| INV-015 | 063, 068–076 | Removing Tailscale/SaaS breaks core authority semantics |

All runtime rows currently have DECLARED requirements and UNKNOWN implementation evidence. A failing negative test is FAILED, never “expected” unless the runner explicitly tests that failure as its assertion.
