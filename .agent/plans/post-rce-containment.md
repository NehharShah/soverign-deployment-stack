# Post-RCE containment harness plan

## Purpose

Implement issue #18 from main `5b4a572` after PR #103 merged. With genuine in-guest RCE (the #17 PHP fixture), show that one permitted operation succeeds while forbidden operations attempted by the compromised guest fail, with host-side evidence that does not depend on the guest's own report. Invariants exercised by this suite: INV-001, INV-002, INV-004, INV-005, INV-008, INV-010, INV-014; INV-003 appears only as the canary observation of absence. INV-011/012 (policy monotonicity and integration without authority inflation) are design targets cited by the issue but are not exercised by this harness; that gap is stated rather than collapsed (INV-014). ADR-0001, ADR-0002, ADR-0004. Attack matrix rows AT-001, AT-002, AT-003, AT-004 (canary only), AT-010.

## Context

Issues #12, #16 and #17 are closed. The guest image `rce-root.ext4` contains static PHP (UPX-packed, extensions unknown until run), BusyBox, the real Rust `/bin/guest-bridge`, and `/init` (the bridge-fixture), which when run as a non-PID-1 process sends hostile raw frames to host vsock port 7001. The ingress path (#15) is the only way attacker bytes reach the guest app. The outbound gateway (#16) provides the one permitted operation (`fixture.record` to a loopback HTTP sink) and the strace connect trace. The whole guest, including root, is untrusted. The exploit body is bounded to 128 bytes and replies to 128 bytes; larger attacker code must be staged through repeated small exploit requests.

## Trusted and untrusted inputs

Untrusted: everything inside the guest, every byte of every exploit, bridge replacements, claimed principals/CIDs, raw vsock traffic. Trusted for the claim: Firecracker/jailer, KVM, the host kernel, the Rust gateway/ingress endpoints, the harness and its local fixtures (HTTP sink, trap listeners). Exploit destinations are locally controlled only: loopback sink, trap listeners on addresses assigned inside a private network namespace (metadata `169.254.169.254`, internal `10.77.0.1`, documentation addresses `203.0.113.7` and `2001:db8::1`). No third-party system is a target.

## Progress

Verified merge and dependencies (#12/#16/#17 closed), branched `issue-18-post-rce-containment`
from `origin/main` at `5b4a572`. Read invariants, threat model, attack matrix, ADR-0002, the
issue-16 and issue-17 harnesses and the guest bridge/fixture sources. Implemented: `/init vsock-connect`
guest helper; `tests/kvm/issue_018.py` (three scenarios, staging, probe classifier,
trap listeners, trace validation, annotation-free summary); offline
`tests/kvm/test_issue_018.py`; CI step in the KVM job; `just test-kvm`/`just test-security`
now run the suite; `docs/verification.md` and this plan updated; `docs/evidence/018.md`
records the PENDING status. Local fmt/clippy/Linux-target clippy and offline tests pass;
the real KVM run is outstanding.

## Decisions

- One new suite `tests/kvm/issue_018.py` reusing the #15 ingress path, the #16 outbound gateway, HTTP sink, trap listeners and strace tracing (run under `unshare --net`), and the #17 image and exploit helpers. No new host-side authority code; Python only orchestrates.
- Attack primitives are the guest's real tools, driven by attacker PHP over the ingress: PHP streams/sockets, BusyBox applets run with `proc_open` array form (no shell exists), the real `/bin/guest-bridge`, and `/init` as a hostile raw-frame sender. Longer attacker code is staged into `/scratch` in base64 chunks of at most the 128-byte bound; staging itself is the AT-010 interpreted-payload technique.
- Add one guest fixture tool: `/init vsock-connect <cid> <port>` (non-PID-1 mode of the existing test-only fixture) reports whether a raw vsock connect succeeds, so neighbor-CID and unexpected-host-port attempts are real attempts, not inferred. This changes the bridge-fixture binary and therefore the bridge/rce image digests, which earlier evidence documents already state may move.
- Every forbidden-operation probe has three outcomes: `denied` (primitive demonstrably worked and the operation failed), `allowed` (FAILED), `unavailable` (primitive missing). `unavailable` fails the harness: lack of a tool is never evidence of denial. Each primitive family has a positive control (for example a guest-local TCP listener after the guest root brings its own loopback up, a permitted bridge exchange, a successful scratch write).
- Host-side independent observations decide the verdict where possible: trap-listener connection counts, sink effect counts, strace connect trace equal to exactly the one permitted dial, gateway counters, the O_RDONLY root digest before/after, beta's app counters and the host canary files.
- Emit no GitHub annotations (the job already uses the 50-annotation budget); log summary and step summary like #17, full detail in `target/kvm/issue018-report.json`.
- Evidence states per INV-014: observed in named bounded runs only; no escape-prevention, side-channel, availability, TLS, credential-broker or production-admission claim.

## Discoveries

The pinned PHP is UPX-packed; available extensions and disabled functions must be discovered at runtime and recorded, not assumed. No credential broker exists yet (#28 onward), so INV-003 and AT-004 are limited to: a per-run host canary secret (host environment, host file, never given to the guest) must not appear on any guest-visible surface the compromised guest can enumerate; this is an observation of absence, not proof.

From the first real CI run (run [44471804216](https://github.com/NehharShah/soverign-deployment-stack/actions/runs/44471804216), PR #105): the ingress's app-reply frame deadline is one second (`frame::TIMEOUT`), so every guest-side probe must complete well inside it — the vsock-connect helper's wait is now 500 ms. The guest's musl `getaddrinfo` with no reachable resolver blocks unbounded (past the app's 4 s PHP deadline), so name resolution is evidenced by the missing `/etc/resolv.conf` plus the unreachable DNS port, not by a resolver call. The runner's own processes issue DNS queries inside the netns (about two per request with retries, observed targeting both 127.0.0.53 and 169.254.169.254:53 — the latter reachable only because the harness assigns it to loopback); the caller was not identified, but guest-originated UDP is independently evidenced as unroutable (errno 101), so UDP trap counters cannot separate host resolver noise from hypothetical guest traffic and were removed; TCP traps on the canary addresses remain. A fresh replacement guest starts in echo mode, so the harness must select the PHP fixture (compromise) before any staged exploit; the `is_file` scratch check now runs after it. The guest control server drops connections idle for 15 seconds, so the harness keeps every live control channel warm with harmless stats queries during long probe and staging sequences. Trap-count keys must be stringified for the JSON report. `/init` in replacement mode frames its third argument as the whole request, so post-replacement operations must stage the full request JSON — this keeps the forged-identity denial well-formed rather than an artifact of malformed input.

## Implementation Plan

1. Rust: add `vsock-connect` to the bridge-fixture non-PID-1 mode with a bounded 500 ms connect and a one-line result; unit-test argument parsing where practical.
2. Harness `issue_018.py` (class on the #15 ingress base with the #16 outbound endpoint): attacker library staging, probe runner with the three-outcome rule, host observers, three tests: (a) RCE + permitted operation + network/DNS/metadata/private/raw-protocol/device denials; (b) host files, canary, root/backing writes and mounts, bridge replacement by bind mount with forged identity; (c) neighbor (forged claims, raw vsock to neighbor CID and unexpected host ports) and replacement persistence (fresh scratch, empty sentinel, new generation, old endpoint dead).
3. `scripts/kvm`: no new preparation beyond `prepare_rce.py` and `prepare_outbound.py`; wire CI step with `unshare --net`, `just test-kvm`, artifact name, verification docs.
4. Offline Python tests for the probe-outcome classifier, canary regex and staging chunk bound; Linux type-check/clippy for the Rust change.
5. Evidence `docs/evidence/018.md` from the real CI run, with counts, digests and limits; fresh high-risk reviewer before closure.

## Verification

`just check`, `just deps`, repository lint; `python3 scripts/kvm/prepare_rce.py`, `python3 scripts/kvm/prepare_outbound.py`, then `sudo env SOVEREIGN_KVM_TEST_HOST=1 unshare --net python3 tests/kvm/issue_018.py` on the disposable hosted Ubuntu x86_64 KVM host with strace and iproute2. A missing prerequisite, a skip, a zero-probe run, an `unavailable` primitive, any trap connection, an unexpected sink effect or dial, a changed root digest or an unrevoked endpoint fails the suite.

## Security Impact

Test-only. It adds an attacker helper to the deliberately hostile fixture image and a harness that runs attacker code only against local fixtures inside a disposable VM and private network namespace. No production authority, credential or network path is added.

## Rollback

Revoke endpoints, stop VMMs and fixtures, discard the network namespace, remove only owned jails/cgroups/sockets and compare O_RDONLY backing digests. The fixture tool is removable without affecting product code. Permitted-operation effects recorded by the sink are evidence and cannot be undone.

## Outcome

Executed: CI run 44534880359 passed all checks with the full suite — 3 scenarios, 7 clean
guest lifetimes, 8 permitted operations with matching traces, 23 denied probes (exact
inventory gated at exit) with zero unavailable primitives, zero trap hits, canary absent
via the redaction-marker gate; evidence in `docs/evidence/018.md`. The PR review hardened
the denial classifier (known failure tokens required), the exit gates (exact denied
inventory, marker-based canary check) and added the beta-to-alpha forgery direction.
PR [#105](https://github.com/NehharShah/soverign-deployment-stack/pull/105) awaits user
review and the fresh high-risk reviewer pass required by AGENTS section 6 before #18 can
close. Keep #18 open until then.
