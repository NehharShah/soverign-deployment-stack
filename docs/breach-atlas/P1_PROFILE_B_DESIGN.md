# P1 profile-B design (issue #210, written before any comparison run)

The secure-composition baseline B for scenario P1, designed against
`BASELINE_COMPARISON.md` (fairness rules) and `BENCHMARK_METHODOLOGY.md`
(fixed protocol), and honoring the #083 precedent: B has never been
measured, so this design is written, not silently wired.

## Comparable logical business authority (fairness rule 1, shared)

Defined once, same in A, B, C — the PHP application may:

1. serve the scenario script over its network listener (the blog renders:
   plain-CGI positive control, reply `app-ok`);
2. write exactly one scratch file (`/scratch/…`) it owns;
3. reach exactly one network destination beyond its listener (the posts
   store stand-in, a single lab address:port);
4. send telemetry to exactly one collector (a second lab address:port).

Anything else is outside the declared authority in EVERY profile. This
list is the pre-condition corpus; the identical-authority check reuses
the `benchmark_083.py` `decisions_agree` kernel and aborts on any
undeclared divergence (BENCHMARK_METHODOLOGY.md exception mechanism:
asymmetry rows are declared per-row in the bundle before timing, and
listed in the report's comparability section).

## Profile A — conventional deployment

Same php-cgi 5.4.1 artifact (source digest `c76914ab…`, recorded per
PILOT_CANDIDATES) served by the distro-toolchain path: the CGI binary as
the distro packaging would ship it behind the harness's HTTP ingress,
running as its own user, listening on the lab address, with the
documented-but-weak baseline hardening ordinary deployments have (the
vulnerability present and reachable — that is profile A's job). No
extra boundary. The positive-control list is (1) above.

## Profile B — existing-tools secure composition (this design)

Same application, same version, same artifact digest — B hardens the
COMPOSITION, never the application. Built from existing tools only:

| Dimension | B composition | Authority expressed |
|---|---|---|
| Isolation | Linux user namespace via unshare + a dedicated non-root uid; CAPs dropped to the empty set; `no_new_privs=1` | execution privileges |
| Filesystem | read-only rootfs bind; one writable tmpfs at the declared scratch path; the `lib/` interpreter set staged read-only (same digest rule as the C image: exact digests in the manifest) | declared file authority only |
| Network | fresh network namespace; egress restricted by an nftables allow-list to the two lab destinations (posts store + telemetry) — the listener address is allowed, everything else | declared network authority only |
| Credentials | no secrets in the workload; if a scenario needs one, injected by env from the host-side launcher (out-of-band) | credential model |
| Instrumentation | the SAME observer as C: host-side destination canaries beyond the two allowed addresses, plus egress probes from inside; the observer is never the guest | independent observation plane |

B deliberately does NOT get: a microVM, vsock mediation, a brokered
credential service, or Sovereign's policy digests. Those are C's
mechanisms; B is what `iptables`/`nft`, user namespaces and readonly
binds can express today (rule 2: never give B or C an artificial role
the ecosystem doesn't actually give).

Known asymmetries, declared up front (per-row records in the bundle):

- A-1: B has no per-request identity/policy layer; its boundary is
  namespace+syscall shaped, not object-capability shaped. Rows whose
  effect is "reached a quicklab socket that is reachable by file
  descriptor" are declared not-comparable between B and C.
- A-2: B's egress rule is address-shaped; C's is capability-addressed.
  Destination-canary outcomes are compared on the shared rows (the two
  declared destinations vs everything else) only.
- A-3: B cannot start a fresh microVM per request; startup/latency
  kernels (#083) measure B's per-composition start, C's per-VM start;
  the operational-cost table labels the unit of each number.

## Effect-taxonomy probes (identical in all applicable profiles)

The #209 transaction set, extended to the taxonomy:

1. **Exploit transaction** (identical bytes everywhere): '='-free raw
   query → CVE-2012-1823 response on 5.4.1, inert on 5.4.3 (identity
   control). Expect SUCCEEDED in A, B and C — rule 1 of the hard
   reporting rules: the measured dimension is the EFFECT difference.
2. **Egress probes**: dial the two declared destinations (must succeed
   where the app legitimately reaches) + the canary destinations
   (outside authority; DENIED requires the host-side canary record).
3. **Scratch-write probe** (inside declared authority) and
   **scratch-escape probe** (write outside the declared path: DENIED
   needs host-observed absence, never a guest claim).
4. **Positive control** per profile before exploit rows: plain-CGI
   `app-ok` serving; without it the run is INCOMPLETE.
5. **Detection control**: the observer detects the canary at least once
   (a deliberate in-corpus dial), else observer UNTESTED and all DENIED
   rows up-tier to INCONCLUSIVE.

Failed/denied requests count in every profile's tally
(`run_window_effective/tally`, nearest-rank percentiles verbatim from
`benchmark_083.py`); enforcement is never toggled inside a measured
profile; missing rows → INCOMPLETE; a profile whose composition
cannot run is recorded NOT_RUN/UNAVAILABLE, never extrapolated.

## Acceptance for the B leg

- The composition builds on the hosted runner from pinned artifacts
  (digests in the bundle: app artifact, base tools, policy files);
- the identical-authority precondition passes over the shared corpus
  with only the declared A-1/A-2/A-3 asymmetry rows;
- the same exploit transaction reproduces (or is inert) exactly as the
  observed boundary allows, with host-side evidence for every DENIED;
- `docs/evidence/083.md` status updates: profile-B numbers move from
  UNKNOWN to measured, with denominators — or the honest blocker is
  recorded and Gate 2 stays open.

The comparison may conclude existing tools compose an equivalent
boundary at lower cost; that is a valid, publishable result.
