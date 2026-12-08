# Breach Atlas — baseline comparison design (M0)

Three profiles per scenario where technically applicable. The
secure-composition baseline (B) is mandatory, not optional: if existing
tools already provide equivalent containment at lower complexity, the
Atlas must say so.

## Profiles

**A — Conventional deployment.** A documented ordinary deployment of the
same vulnerable application version with reasonable baseline hardening
(unsupported features off, current minor skin of the affected version's
OS packages, sane listening address). It runs the application as
shipped: the vulnerability is present and reachable.

**B — Existing-tools secure composition.** The same application behind
an existing-tools boundary composed without Sovereign — e.g. network
namespace + firewall allow-list in front of the service, secrets
injected out-of-band where supported, read-only rootfs, dropped
capabilities / non-root user, an egress proxy scoped to the app's
documented needs. B is built to provide, from existing tools, as close
to the same authority boundary as the scenario's declared authority —
not to be strawmanned and not to fail silently.

**C — Sovereign.** The actual Sovereign runtime (Firecracker microVM,
vsock-mediated connectivity, capability/connector policy, brokered
credentials, evidence pipeline).

## Recorded per profile (all three, mandatory fields)

- artifact digest and software version of the vulnerable application;
- architecture and runtime (container engine / microVM / VM, base image);
- CPU and memory allocation; network namespace and privileges;
  filesystem privileges (writable paths, mounts);
- credential model (what secrets exist inside the workload, how injected);
- identity and policy configuration (digest of the effective policy);
- exposed legitimate application functionality (the positive-control list);
- measurement instrumentation used (strace, gateway events, canaries,
  destination listeners) — the observer must be independent of the guest.

## Fairness rules (binding)

1. Define comparable logical business authority BEFORE runs: a concrete,
   shared list of legitimate operations for the scenario (e.g. the PHP
   blog renders posts; only the posts store is reachable; telemetry
   goes to one collector). Every profile decrees this same list.
2. The Sovereign workload must not be given an artificially small role
   while baseline A keeps administrator credentials. Where none of the
   three profiles can express the same role, that asymmetry is a
   recorded limitation, not a normalization.
3. Differences between profiles that could explain an effect difference
   (resource allocations, listeners, base image age) are recorded in
   the bundle; the first-pass report must not attribute to enforcement
   what the deployment difference explains.
4. Failed requests and denied probes count in every profile's metrics.
5. A profile that cannot be built is recorded UNAVAILABLE for that
   profile; the other profiles may still report, but the comparison
   result for the missing leg is NOT_RUN, never extrapolated.

## Existing precedent to respect

`scripts/benchmark_083.py` already enforces: identical decision corpus
before timing (`decisions_agree`), enforcement-declared-enabled, full
failure accounting, INCOMPLETE-on-missing-rows and named prerequisites
with honest exit on absence (`docs/evidence/083.md`). The Atlas runner
reuses these kernels verbatim and extends them with the effect probes;
it must not weaken them.

Current honest status of the B profile: the #083 composition baseline
is DECLARED wiring only — no measurement leg has ever executed on the
KVM host (`docs/evidence/083.md`, numbers UNKNOWN). Gate 2 in
`EXECUTION_ROADMAP.md` closes this before any cross-profile claim.
