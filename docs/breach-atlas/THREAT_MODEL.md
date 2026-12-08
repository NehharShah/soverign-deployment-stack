# Breach Atlas — threat model (M0)

Reads against the repository threat model (`THREAT_MODEL.md` at repo
root) and `SECURITY_INVARIANTS.md`. The Atlas inherits INV-001 (assume
guest compromise), INV-002 (no ambient network), INV-003 (no
unnecessary credentials), INV-004 (explicit authority), INV-005 (fail
closed), INV-009 (no ambient metadata credentials), INV-010
(host-established identity), INV-013 (explainability), INV-014 (honest
security status) and INV-015 (provider replaceability).

## Adversary model per experiment

**Pre-compromise.** The adversary is the scenario's historical
unauthenticated (or least-privileged) attacker, as documented by the
advisory. Nothing in the runner may smooth this: patch levels, disabled
features and endpoint guards must match the historical deployment.

**Post-compromise (the object under measurement).** Arbitrary code
execution inside one workload's boundary, exactly as INV-001 assumes.
The Atlas measures what that adversary can still do:

- read or exfiltrate what the workload can reach (filesystem, ambient
  secrets, broker-held credentials);
- egress on ambient or granted channels (any-destination sockets,
  private-network reach, redirect/protocol evasion through granted
  connectors);
- impersonate or reach neighbor workloads using granted identity;
- persist (executable-root mutation, scratch state, durable app data);
- exhaust shared resources inside lab budgets;
- abuse genuinely granted capabilities and their budgets/revocation.

Sovereign's claim under test is NOT that this adversary is stopped. It
is that the adversary's *effective authority* is bounded to declared
authority, and that the boundary accounts for the difference.

## What the threat model does NOT cover (honest limits)

- No host-escape, hypervisor-escape, side-channel or denial-of-the-host
  claims; KVM fixture evidence stops at per-instance containment.
- No compromise of the control plane, the artifact pipeline or CI; the
  build plane never grants runtime authority (INV-007) and is out of
  scope except as a replay risk.
- The benchmark cannot observe attacks the guest performs entirely
  internally unless an instrument observes a side effect outside the
  guest (this limitation is recorded per-probe, per `EVIDENCE_SCHEMA.md`).

## Authorization and containment envelope (mandate section 2, binding)

1. Exploit execution only against owned disposable environments:
   prepared local fixture guests, disposable GitHub-hosted runner
   sessions, local lab networks and controlled canary sinks.
2. No scanning, brute force or exploitation of public infrastructure.
   Public-domain connectivity is used only as low-rate, harmless egress
   policy probes where required — measuring the workload's
   egress authority, not the target.
3. Public demonstration of a deliberately vulnerable workload through a
   tunnel is forbidden. Correction recorded from review: the existing
   demo-live window (`tests/kvm/demo_live.py`) EXPOSES executing probe
   recipes over a quick tunnel for a held window — it is a contained,
   disposable executing endpoint, and the Atlas must not treat it as
   the read-only public channel the mandate requires; Atlas live
   execution stays inside separately controlled runner sessions and
   published surfaces are read-only.
4. Canary and sink services live inside the runner's isolated network
   namespace; they carry no credentials and no external outbound grants.

## Assets, trust boundaries and measurement honesty

| Asset | Boundary | Note |
|---|---|---|
| Vulnerable guest workload | host ingress ↔ guest app | the exploit target; fully untrusted per INV-001 |
| Host gateway/connectors | guest ↔ vsock ↔ host | measures allowed/denied effect, owns canaries |
| Baseline deployment (profile A/B) | lab-only | records its own credential model; never internet-exposed |
| Evidence bundle | host-side, integrity-bound | DENIED/UNAVAILABLE distinction is enforced from runner/observer data only — no guest self-report counts as evidence (AT-020) |

Guest-side claims are evidence class DECLARED at best. DENIED requires
a host-side observation; if the probe could not execute, the recorded
outcome is UNAVAILABLE or INCONCLUSIVE, never DENIED.
