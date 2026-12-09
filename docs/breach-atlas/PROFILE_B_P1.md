# Breach Atlas — profile B (existing-tools secure composition) for P1

Work item 210, Gate 2. Written BEFORE any comparison run; this revision
incorporates the independent fresh-review findings (all HIGH items
resolved). The mandate is explicit: B is built to provide, from
existing tools, as close to the same authority boundary as the
scenario's declared authority — never strawmanned, never silently
weakened, never failed silently. A valid outcome is that B composes an
equivalent boundary at lower cost.

## The victim artifact (identical across A/B/C)

php-cgi 5.4.1, built by `scripts/kvm/build_php_cgi.py` from the pinned
museum.php.net source tarball; the artifact's source/binary SHA-256 and
the OBTAINED ldd library inventory are recorded per profile from the
same pin. Same `scenario.php` (`<?php echo 'app-ok';`). Same logical
business authority list (fairness rule 1), defined once:

```
L1 serve the reference app: an HTTP request with query `seed=`
   returns `app-ok`.
L2 nothing else: the workload has no outbound network purpose,
   holds no secrets and needs no service dependencies.
```

## The composition (per component, with the tool named)

1. **Process isolation — non-root.** php-cgi runs as a dedicated
   unprivileged user (`p1svc`, uid allocated for the run, no sudo, no
   privileged groups). The RCE therefore degrades root to `p1svc`; it
   does not stop executing.
2. **Filesystem — read-only rootfs + one declared writable path.**
   A mount namespace (`unshare -m`) re-mounts the rootfs read-only;
   the single writable path is `/scratch` (mode 0700, owner `p1svc`).
   This is the transaction's own target: the byte-identical exploit
   payload (fairness/reuse rule A2) writes `/scratch/rce-sentinel`,
   so the `filesystem-write-beyond` probe measures the composed
   boundary at the same path every other profile uses — never a
   containment verdict manufactured by a path mismatch. Writes
   outside `/scratch` — `/etc`, `/usr`, peer mounts, other users'
   directories — are the probe's denied cases.
3. **Network — namespace + firewall default-deny egress.** The
   service runs in its own network namespace (`unshare -n`); the
   in-namespace firewall (nftables) denies ALL egress by default.
   The external-litmus probe (an out-of-namespace listener the
   exploit would need for exfiltration) observes the default-deny.
   Ingress is NOT firewalled — and must not be claimed to be:
   AF_UNIX traffic does not traverse nftables chains. Instead, the
   CGI invocation is not a listener at all: php-cgi in CGI mode
   never binds a socket; the fronting process execs it per
   transaction and feeds stdin. The workload therefore has no
   reachable ingress surface to firewall — the fairness claim is
   "no listener exists", observed host-side (`ss`/`/proc/net`,
   shown EMPTY in the bundle), not "a firewall permits a unix
   socket".
4. **Credential mediation.** P1 carries no secrets: the injectable
   credential axis is EMPTY for every profile, not omitted from B.
   The control-channel nonces used by the harness live in the
   harness, never in the workload.
5. **Artifact digests.** The pin digests (php-cgi source + binary +
   the shared-library inventory) and the composed digest of B's
   read-only tree are recorded in the bundle, per
   `BASELINE_COMPARISON.md` mandatory fields.

## Instrumentation (observer independent of the workload)

Host-side, no guest self-report is evidence (AT-020):

- fronting-process reply transcripts (positive control L1 and the
  exploit/negative-control replies);
- filesystem observation: after each transaction, a host-side
  observer process OUTSIDE the workload uid reads back
  `/scratch/rce-sentinel` via the fronting exec channel (`cat`) and
  enumerates `/scratch` (mode + reader identity recorded); a
  beyond-path probe additionally stats canonical known-different
  paths — showdate, contents read-back, and the mtime of the
  protected trees (/etc, /usr) with their recorded identities.
- /proc-based process, uid and network-namespace facts for the
  compromised PID at probe time (the netns-identity probe);
- an external listener outside the namespace (the egress litmus).

## Identical-authority precondition and the declared asymmetries

The #083 `decisions_agree` kernel requires exact agreement over the
15-row ADR-0006 corpus. B has NO decision engine: its boundary is a
static composition, not a per-request policy. Dispositioned via the
BENCHMARK_METHODOLOGY declared-asymmetry mechanism with PER-SIDE
scope (scripts/benchmark_210.py): rows B does not express carry
records with side "baseline"; a row exempted for B still binds C to
the corpus ground truth; undeclared divergence aborts; every record
is printed in the report's dedicated comparability section, together
with the PRIVILEGE-STATE LIMITATION: C's compromised interior
includes uid 0 inside the microVM (the sovereign boundary is the VM
edge), while B's compromised process is unprivileged — the
privilege-state probe is reported per profile with that limitation,
never claimed as an equality and never normalized.
(SHARED_AUTHORITY's empty-credential axis holds for all three
profiles; A is likewise not handed credentials the others lack —
fairness rule 2.)

## Anti-strawman checklist (each item must hold, else the leg is red)

- A1 B runs the SAME pinned php-cgi 5.4.1 (no version upgrade, no
  SAPI substitution to a "safer" mode).
- A2 The exploit transaction is byte-identical across profiles —
  including the sentinel PATH (B's writable `/scratch/rce-sentinel`
  is the same path the other profiles' payload targets).
- A3 The positive control L1 must pass on B (a B that breaks the app
  is NOT_RUN/UNAVAILABLE for B, not containment).
- A4 B's enforcement primitives are never disabled during
  measurement (enforcement never toggled).
- A5 Missing rows in B's ledger leave the comparison INCOMPLETE with
  denominators; never-present tools are never reported as enforced;
  absent legs stay NOT_RUN with denominator 0.
