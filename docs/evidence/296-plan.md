# ExecPlan — #296 capability-scoped model inference and MCP access for an isolated agent

## Goal

A benign isolated agent fixture reaches exactly one model inference endpoint and one
read-only MCP-style service through narrowly scoped, host-brokered operations, proving
the independently approved authority ceiling survives agent tooling — the agent never
gains broad outbound networking or distributed credentials.

## Approach: compose, do not adapt

`src/connector.rs` already represents every semantic this issue needs:

- exact-match `ConnectorSpec` (endpoint, method, path, resource, status, request/
  response byte limits, timeout, concurrency),
- host-side single-injection-location credential reference (`INV-003`),
- deny classes with zero-effect-on-denial accounting (`INV-013`).

So **no new adapter** is proposed. A thin host-side `agent_broker` composes existing
primitives:

1. **Tool catalog** — a host-assigned name→capability map. The agent may only invoke
   catalogued names; any other name is `UnknownTool`. The catalog is host-constructed;
   no API accepts agent/model-supplied capability definitions.
2. **Budget binding** — every invocation reserves and settles an explicit effect count
   through `GrantRegistry::reserve`/`commit` under an `OperationToken`, inside the
   grant's approved ceiling. Budget exhaustion denies as `BudgetExhausted`; a replayed
   token is the existing idempotent `Retry`.
3. **Credential-reflection gate** — the broker denies attempts whose declared payload
   or headers carry the credential reference (or a guessed secret shape) before any
   reservation or dispatch. Credentials never enter agent-visible prompts/responses.
4. **Content authority fence** — model/tool output returns to the application as
   opaque `OutputPayload` bytes. The output is consumed by no broker mutation API;
   there is no path from output to catalog, spec, credential or budget state. This is
   structural (types + private fields), asserted by tests that pump escalation-shaped
   output back at the broker and observe zero state change plus named denials.

Denial classes the fixture must demonstrate (all pre-dispatch, zero upstream effect):
`UnknownTool`, `MethodMismatch` (POST against the read-only MCP tool — the "disallowed
method" control), `HostMismatch` (wrong destination), `BudgetExhausted`, and
`CredentialReflection`.

## Runtime lane and cost disclosures (INV-014)

- Inference/MCP services are **local loopback TCP fixtures** (disposable, no runtime
  support required) — PROVEN live in tests.
- **No external model provider is called.** The provider-name field of the inference
  spec is a fixture label; what a real provider would see, upstream retention, and
  actual billing behavior are **UNKNOWN / UNVERIFIED LIVE**. Declared cost bounds are
  the per-call effect budget and the request/response byte ceilings; actual spend is
  not observable here.
- The broker performs no I/O itself; dispatch is the harness writing gate-produced
  bytes onto the fixture socket after admission and reservation, as in the #031
  harness. TLS/DNS remain transport concerns outside the gates.

## Deliverables

- `src/agent_broker.rs` — tool catalog + budgeted invocation + reflection gate +
  opaque output payload.
- `tests/issue_296.rs` — benign bounded task on real local fixtures; deny controls
  with zero-effect accounting; authority-fence negative controls; budget exhaustion
  and token replay.
- `docs/evidence/296.md` — ladder classification, cost/trust disclosures, runtime
  manifest, model-visibility section (what the model/provider can and cannot see).

## Non-goals

- No vendor SDK in the core; no real provider integration; no shared orchestrator
  beyond the versioned, optional reference interface exposed by the module docs.
