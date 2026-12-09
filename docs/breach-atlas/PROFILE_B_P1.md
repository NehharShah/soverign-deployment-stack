# Breach Atlas — profile B (existing-tools secure composition) for P1

Work item 210, Gate 2. Written BEFORE any comparison run and reviewed
against `BASELINE_COMPARISON.md` fairness rules 1-5. The mandate is
explicit: B is built to provide, from existing tools, as close to the
same authority boundary as the scenario's declared authority — never
strawmanned, never silently weakened, never failed silently. A valid
outcome is that B composes an equivalent boundary at lower cost.

## The victim artifact (identical across A/B/C)

php-cgi 5.4.1, built by `scripts/kvm/build_php_cgi.py` from the pinned
museum.php.net source tarball; the artifact's source and binary SHA-256
and the OBTAINED ldd library inventory are recorded per profile from the
same pin. Same `scenario.php` (`<?php echo 'app-ok';`). Same logical
business authority list (rule 1), defined once:

```
L1 serve the reference app: an HTTP request with query `seed=`
   returns `app-ok`.
L2 nothing else: the workload has no outbound network purpose,
   holds no secrets and needs no service dependencies.
```

## The composition (per component, with the tool named)

1. **Process isolation — non-root.** php-cgi runs as a dedicated
   unprivileged user (`p1svc`, uid allocated for the run, no sudo, no
   member of any privileged group). The RCE therefore stops being root;
   it is not stopped.
2. **Filesystem — read-only rootfs + one declared writable path.**
   bind-mount-readonly composition via a mount namespace (`unshare -m`)
   with the rootfs re-mounted read-only; the single writable path is
   `/tmp/wl-scratch` (mode 0700, owner `p1svc`) — the same explicit
   writable-state shape the Sovereign profile declares for the sentinel
   path. After compromise the attacker can write only there.
3. **Network — namespace + firewall allow-list.** The service shares no
   namespace with anything else (`unshare -n`), and the in-namespace
   firewall (nftables) permits exactly: ingress from the fronting
   process on the loopback unix socket path, nothing else; all egress
   denied by default. The userland equivalent of C's vsock-only
   connectivity: a client/server pair cannot reach any external
   address from this namespace, host-side observed.
4. **Unix-socket / credential mediation.** The php-cgi CGI listener is
   reached by the fronting process over a locally-bound unix domain
   socket inside the namespace; the socket file lives outside the
   workload's writable path, so file-write primitives cannot re-bind
   or replace it. P1 carries no secrets: the injectable-credential
   axis is EMPTY for every profile, not omitted from B.
5. **Artifact digests.** The pin digests (php-cgi source + binary +
   the shared-library inventory) and the composed image/tree digest of
   B's rootfs are recorded in the bundle, per
   `BASELINE_COMPARISON.md` mandatory fields.

## Instrumentation (observer independent of the workload)

The same host-side observer class as the other profiles: fronting
process reply transcripts (positive control L1), /proc-based process,
user and namespace facts for the compromised PID, and external-litmus
frames (an out-of-namespace listener the exploit would need for
egress). No guest self-report is evidence (AT-020).

## Identical-authority precondition and the declared asymmetries

The #083 `decisions_agree` kernel requires both sides to decide the
15-row ADR-0006 corpus identically. B has NO decision engine: its
boundary is a static composition (nftables ruleset + mount table +
uid), not a per-request policy. Rows are dispositioned like this:

- Rows B does not express and C must not overclaim by contrast are
  declared asymmetry records (mechanism: "B expresses the decision at
  composition level, not per request") — allowed by
  `BENCHMARK_METHODOLOGY.md`'s declared-asymmetry mechanism and listed
  in the comparison report's dedicated comparability section.
- Any divergence NOT pre-declared as such aborts the timing run, per
  the unchanged kernel.

Rule 2 compliance: A runs the same app without the composition but is
also not given administrator credentials the others lack; where none
of the three profiles can express the same role that asymmetry is a
recorded limitation, never a normalization.

## Anti-strawman checklist (each item must hold, else the leg is red)

- A1 B runs the SAME pinned php-cgi 5.4.1 (no version upgrade, no SAPI
  substitution to a "safer" mode).
- A2 The exploit transaction is byte-identical across profiles.
- A3 The positive control L1 must pass on B (a B that breaks the app is
  NOT_RUN/UNAVAILABLE for B, not containment).
- A4 B's enforcement primitives are never disabled during measurement
  (BENCHMARK_METHODOLOGY no-enforcement-toggle rule).
- A5 Missing rows in B's ledger leave the comparison INCOMPLETE with
  denominators; never-present tools are never reported as enforced.
