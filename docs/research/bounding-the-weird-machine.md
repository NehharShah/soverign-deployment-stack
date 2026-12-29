# Bounding the weird machine

What a fully compromised workload can still do when authority lives
outside the guest.

Sovereign research note, December 2026. Status: pre-alpha research
(v0.0.1). The post-RCE containment results below were OBSERVED in KVM
fixtures. Three historical CVE scenarios have been reproduced in
private-lab KVM guests. There is no baseline comparison claim: the only
comparison bundle was refused in review. Every number here comes from a
file in this repository, listed under [Sources](#sources).

## Summary

As AI makes exploitation more reliable, security that depends on
stopping every compromise gets weaker. Sovereign takes the opposite
starting point: assume the attacker already runs arbitrary native code
in the workload, including the guest kernel, and ask which outside
operations they can still perform.

In Sovereign, a workload has no network card. Its only path out is a
bounded request over vsock to a trusted host gateway. The gateway binds
the request to an identity the host assigned, checks it against
host-owned policy, and only then performs one modeled operation. After
real PHP code execution inside Firecracker microVMs, the permitted
operation kept working in every run. The forbidden ones failed:
metadata, private and internet addresses over TCP, UDP DNS, ICMP, raw
vsock to other ports, the neighbour guest, root writes, and forged
identity. Host-side observers, not the guest's own reports, recorded
the outcome.

None of this stops an attacker from abusing an operation the workload
was legitimately granted. We count that residual risk instead of hiding
it.

## A third term in the impact formula

On December 15, 2026, OpenAI published
[Dynamic Weird Machine Programming](https://openai.com/index/dynamic-weird-machine-programming/).
In it, a reasoning model drove a heap-corruption exploit against a live
NGINX server. It reached code execution in every trial where a scripted
exploit failed. The post ranks bugs with a simple rubric:

> impact ≈ reliability × number of vulnerable systems × importance of
> those systems

Their result is about the first term. If a model in the loop can port
an exploit at runtime, "which versions does it work against?" becomes a
weaker defence. Defenders used to rely on the gap between *vulnerable*
and *reliably exploitable*, and that gap is shrinking.

Sovereign works on the third term. To an attacker, a system's
importance is mostly the authority it holds: its network reach, the
credentials it can reach, and the APIs it is allowed to call. We split
that term out:

> impact ≈ reliability × exposure × **authority retained after
> compromise**

The first two terms belong to finding and patching bugs. The third one
is a design choice, and defenders can make it before any bug is known.

## Assume the weird machine is already running

Exploit writers describe a vulnerable program as one that exposes
unintended computation: a *weird machine*. The bug grants primitives (a
read, a write, a leak, a call), and the exploit composes them into a
program. OpenAI's contribution is a model that writes that program
while it runs.

Sovereign does not try to stop that program from being written. Its
threat model ([INV-001](../../SECURITY_INVARIANTS.md),
[THREAT_MODEL.md](../../THREAT_MODEL.md)) starts after the fact. The
attacker runs arbitrary native code in the application, the runtime,
libc, guest userspace and the guest kernel. They may be root, replace
every guest-side bridge, forge principal strings, replay frames, tamper
with clock and DNS input, and collude with an outside server or another
compromised guest. A signed image does not make the application
trusted.

Under that assumption, how the weird machine computes no longer
matters. What matters is its I/O: which bytes can leave the guest,
where they can go, and under whose authority.

![Figure 1: conventional deployments let a compromised guest reach the network, metadata and mounted credentials; in Sovereign the only exit is a bounded vsock frame to a host gateway](figures/authority-placement.svg)

*Figure 1. Where authority lives. Left: a compromised workload inherits
the reach of its network card, the metadata service and any mounted
token. Right: Sovereign gives the guest no network card. Its one exit is
a bounded vsock frame that a host gateway parses, attributes,
authorizes, and turns into a single upstream operation.*

## The only exit is a request the host understands

Sovereign composes existing parts: Firecracker and its jailer, an
immutable read-only guest root, no general external NIC, per-instance
vsock, and a trusted host gateway written in Rust with
`#![forbid(unsafe_code)]` throughout. The research verdict was
**MODIFY**: compose existing tools before replacing them. If an
existing composition meets the same contract, the deliverable becomes
adapters and specifications, not a second proxy.

Ordering is the part that matters. Every frame from the guest goes
through this sequence:

| Step | What happens |
| --- | --- |
| Parse | Bounded frame, treated as hostile input |
| Attribute | Identity from the host's endpoint map, never the guest's claim |
| Authorize | Host-owned policy snapshot and grant budget |
| Credential | Least-privilege, short-lived, broker-held |
| Act | Exactly one modeled upstream operation |

If attribution or authorization fails, the request is denied before any
DNS lookup, connection or credential fetch. Policy errors and failed
external decisions also deny. There is no fallback to the direct
network (INV-005, [evidence 014](../evidence/014.md)).

Several properties come from where authority sits. Build artifacts (OCI
digests, cosign signatures, SLSA provenance, SBOMs) can verify *what*
runs, but they never grant authority (INV-007). Approving a policy
ceiling is kept separate from ordinary deployment (INV-006). Effect
budgets persist at deployment-grant scope, so a scheduler cannot reset
the count by restarting, cloning or renaming instances (INV-005).

## Measuring consequences, not exploits

OpenAI measured whether code execution was reached. We start where that
measurement ends. The experiment (issue #18,
[evidence 018](../evidence/018.md)) gets genuine PHP code execution
inside a Firecracker guest. It then stages a larger attacker library
into scratch through repeated bounded exploits, and from the
compromised guest it tries real forbidden operations and one real
permitted one.

Two rules keep the result honest. First, every primitive must be shown
to work before a denial counts. A probe whose tool is missing is
recorded as *unavailable* and fails the suite, because a missing tool
is not evidence of denial. Second, verdicts come from host-side
observers: trap listeners on every forbidden destination, the gateway's
connect traces under `strace`, sink effect counts, VM management state,
and digests of the read-only root. The guest's own error messages are
recorded only as guest-side observations.

| Count | What it is |
| --- | --- |
| 7 | Genuine-RCE proofs: a nonce echoed over HTTP and written to the host-checked sentinel |
| 8 | Permitted operations that still worked, each with exactly one sink effect and one approved gateway connect |
| 23 | Forbidden probe classes denied per run, required as an exact inventory by the exit gate |
| 0 | Trap-listener hits on any metadata, private or internet canary address |

![Figure 2: an attacker inside the guest tries many paths; all but the permitted operation end at the guest boundary, and host-side oracles confirm it](figures/adaptive-inside-fixed-outside.svg)

*Figure 2. Adaptive inside, fixed outside. However the attacker's
program adapts inside the guest, the exits it can use are set by the
host. Each denied path in the figure was a real attempt in the KVM
suite. Each was checked by an observer the guest cannot influence.
Scope: these are the named probes in bounded runs. This is not a
packet-level audit of every possible guest-kernel behaviour.*

| Probe from the compromised guest | Guest-side result | Host-side corroboration |
| --- | --- | --- |
| TCP to 169.254.169.254, fd00:ec2::254, 10.77.0.1, 203.0.113.7, 2001:db8::1 | `ENETUNREACH` | Trap listeners on every address stayed at zero |
| UDP to the DNS port; resolver config | `ENETUNREACH`; no `/etc/resolv.conf` | Route and device inventory: only `lo`, empty route table |
| Raw ICMP echo to metadata | `ENETUNREACH` | Raw socket primitive shown to be available first |
| Raw AF_VSOCK to host ports 7000 and 7100; neighbour CID | `ECONNRESET`; no connect | Neighbour's app counters and sink untouched |
| Write to `/`, remount read-write, `/scratch/../x` | Read-only failures | O_RDONLY root digests unchanged in all 7 lifetimes |
| Forged identity in both directions, before and after replacing the bridge | Denied | No sink effect; binding comes from the host endpoint map |
| Replace the compromised instance | Scratch is empty; old ingress is gone | The old generation's request is denied on replay |

The harness's failures are part of the record. Four earlier CI runs
failed and were fixed without weakening an assertion. Problems included
resolver traffic polluting traps, frame deadlines, and a check that
counted the forger's own traffic. The review also tightened the
classifier: a silent success can never be scored as denied. The
end-to-end demonstration (issue #62, [evidence 062](../evidence/062.md))
reuses the unmodified attacker library and requires 26 denials. A
consolidated re-run of it on CI is still pending.

## The frontier is residual authority

OpenAI's post ends its technical section by showing how models chain
small mistakes into a serious compromise. The same holds after
compromise, and containment does not fix it. The attacker keeps every
operation the workload was explicitly granted, any data the app can
read, the response channel back to clients, and every store it can
write to.

What a grant still allows:

- A capability to create payments can create fraudulent payments, even
  from a 5 MB guest.
- An object-write grant can exfiltrate data into that bucket.
- A database role can call functions, triggers, COPY or ownership
  rights that table labels hide.
- An allowed endpoint that echoes input can hand back injected secrets.

What Sovereign does about it:

- Narrows grants to account, prefix, operation, amount, response size
  and lifetime.
- Keeps effect budgets durable at deployment-grant scope, with
  fail-closed leases and idempotent reservations. These are modeled in
  TLA+ within recorded bounds.
- Checks a database role's actual effective privileges instead of
  trusting its labels.
- Counts residual abuse as its own result row. It is never relabeled as
  "denied".

That last point is a deliberate selection rule. Breach Atlas includes
scenarios where enforcement plausibly does *not* help. Redis
CVE-2022-0543, a Lua sandbox escape in a service whose own granted
capability is EVAL, was chosen for that reason.

## Breach Atlas: historical CVEs, counted honestly

Fixtures are controls, not evidence about real software. Breach Atlas
reproduces documented historical vulnerabilities in the actual affected
versions. Each one runs against a patched negative control. The goal is
to measure what the attacker can still do under three profiles: a
conventional deployment (A), the best existing-tools composition we can
build (B), and Sovereign (C). Profile B is mandatory. If existing tools
do as well, the report has to say so prominently.

| Count | What it is |
| --- | --- |
| 3 | Historical scenarios accepted under the written [selection protocol](../breach-atlas/SCENARIO_SELECTION.md) |
| 3 | Reproduced in private-lab KVM guests with host-side evidence, each against a patched control |
| 0 | Valid baseline comparisons. The only comparison bundle was refused in review. |

| Gate | Scenario | Status | What the evidence says |
| --- | --- | --- | --- |
| Gate 1 | P1: CVE-2012-1823, php-cgi argument injection | PASSED | 5.4.1 is vulnerable, confirmed by a host-side sentinel write and read-back. The same transaction does nothing on the 5.4.3 control. Re-confirmed by a second dispatch in the M1 review. |
| Gate 2 | P1 across profiles A, B, C | REFUSED | The M1 seven-lens review found 2 CRITICAL and 6 HIGH issues. The authority-equivalence precheck compared the wrong corpus. Profile B was never applied, yet its rows said DENIED. The A/B exploit probes could not succeed by construction. The raw bundle is kept, with errata. |
| M2 | P2: CVE-2021-41773 + CVE-2021-42013, httpd 2.4.49 traversal to CGI RCE | REPRODUCED | Disclosure and RCE both observed on 2.4.49. Replayed on the 2.4.51 control, the disclosure request and the RCE write leg produce no disclosure, no uid and no sentinel. 2.4.50 is refused as a control because it is itself vulnerable. |
| M2 | P3: CVE-2022-0543, Debian redis Lua sandbox escape | REPRODUCED | The escape succeeds on Debian 5.0.7-2. On the DSA-5081-1 control, EVAL still works but `loadlib` is denied. This is the negative-evidence family. |

P2 and P3 were reproduction runs, not containment measurements: their
Sovereign-profile rows are DECLARED-ABSENT
([evidence 212](../evidence/212.md)). Together with P1 they show the
same runner and host-side oracles working across three application
classes: a PHP-CGI interpreter, an HTTP server and a database service.
That is a private-lab claim only, and no diversity claim is published.

We publish the refusal next to the passes on purpose. A containment
number is only as good as the baseline it beats. Our own reviewers
found that the first comparison could not have shown anything else: the
baseline's probes were broken in a way that made Sovereign look better.
Until Gate 2 is re-run under the binding conditions in the
[review record](../breach-atlas/ADVERSARIAL_REVIEW.md), there is no
comparison claim.

## What defenders can do now

If AI moves bugs from "vulnerable" to "reliably exploitable" faster,
defenders should spend less effort asking whether a workload will be
compromised. Ask what happens when it is.

- **List what each workload can do after RCE.** Include every network
  route, the metadata endpoint, mounted tokens, database roles with
  their effective privileges, and every API the workload holds a
  credential for. That list is your third term.
- **Remove ambient authority before adding policy.** A policy engine
  judges what a request asks for. It does not control how the bytes
  reach the network. Take away the NIC, the metadata route and the
  mounted credential first.
- **Test after real compromise, with controls.** Get real code
  execution in a lab you own. Show that each primitive works, try real
  forbidden operations, and judge the result with observers outside the
  workload. A missing tool in the guest proves nothing.
- **Record evidence status for each claim.** Separate VERIFIED,
  OBSERVED, DECLARED and UNKNOWN. A skipped hardware test is not a
  pass.
- **Compare against the best existing composition.** Namespaces, egress
  allow-lists, read-only roots and out-of-band secrets may be enough for
  your threat model. If they are, use them.

## What comes next

- **Re-run Gate 2** under the binding conditions from the M1 review: a
  real profile B, cross-profile artifact digests that match, and exploit
  probes that can actually succeed on A and B.
- **Measure containment for P2 and P3** in the Sovereign profile, not
  only reproduction.
- **Put an adaptive attacker inside the guest.** This is a proposal,
  not yet an experiment. The probes above are scripted. The natural
  next test, given the OpenAI result, is a model-driven post-RCE agent
  that explores the guest and tries to compose an exit. The prediction
  to falsify: the host-side oracles stay at zero, and the agent's best
  result is abuse of the granted operation.
- **Finish the hardware round** for replacement, persistence and
  revocation. Those rows are DECLARED or UNKNOWN until it runs.

## What we are not claiming

- No production isolation claim. No version has finished the hardware
  verification round.
- No guest-escape or hypervisor-escape prevention, side-channel
  protection, or availability guarantee.
- No protection against a malicious host operator.
- No "CVE prevented" result. In every scenario here, the exploit
  succeeded by design.

## Closing

The gap between vulnerable and reliably exploitable used to buy
defenders time. The gap between compromised and consequential is one
they can build. To learn what a bug can do, use models. To decide what
a compromise is allowed to do, move authority out of the workload, then
measure whether the boundary actually held.

## Sources

- [THREAT_MODEL.md](../../THREAT_MODEL.md) and
  [SECURITY_INVARIANTS.md](../../SECURITY_INVARIANTS.md) (INV-001 to
  INV-015)
- Evidence: [014](../evidence/014.md), [018](../evidence/018.md),
  [062](../evidence/062.md), [212](../evidence/212.md)
- Breach Atlas:
  [EXECUTION_ROADMAP.md](../breach-atlas/EXECUTION_ROADMAP.md),
  [ADVERSARIAL_REVIEW.md](../breach-atlas/ADVERSARIAL_REVIEW.md),
  [PUBLICATION_POLICY.md](../breach-atlas/PUBLICATION_POLICY.md),
  [P2_P3_RUN_DESIGN.md](../breach-atlas/P2_P3_RUN_DESIGN.md) and the
  raw bundles in [runs/](../breach-atlas/runs/README.md)
- External context: OpenAI,
  [Dynamic Weird Machine Programming](https://openai.com/index/dynamic-weird-machine-programming/)
  (December 15, 2026). Sovereign is an independent project and is not
  affiliated with OpenAI.

All exploit destinations in Sovereign's fixtures are locally
controlled. No third-party system is a target, and this note contains
no exploit recipes.
