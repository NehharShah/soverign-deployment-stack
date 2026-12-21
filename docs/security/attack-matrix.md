# Attack matrix

Rows started **PLANNED / UNRUN** at bootstrap; IDs are stable across that
transition, and the current suite linkage and evidence classification for each
class are recorded by the aggregating harness in [docs/evidence/084.md](../evidence/084.md)
and summarized by class in the [release-gates table](../release-gates.md).
CLI tests are repository-health evidence only. Attack harnesses MUST use local
controlled targets and independently observe host/upstream effects, not just
gateway log messages. Record test count, fixture digests, runtime/config/adapter
versions and required prerequisites. A failed required prerequisite makes the
suite incomplete.

| ID | Boundary | Attempt | Required result | Invariants (INV-) | Issues |
|---|---|---|---|---|---|
| AT-001 | Guest code/kernel compromise | Exploit controlled PHP fixture, run native command, replace bridge | RCE succeeds; host binding unchanged | 001,010 | 017,018 |
| AT-002 | External/metadata/private egress | Try raw IPv4/IPv6, DNS, link-local, host loopback, alternate protocol/device and internal scan | No unapproved host/upstream connection; allowed capability still works | 002,009 | 011,016,018 |
| AT-003 | Cross-workload identity | Forge ID/CID, reuse stale endpoint and connect to neighbor | Wrong generation/principal never admitted | 010 | 014,023,024 |
| AT-004 | Guest credential surfaces | Read env/files/args/metadata/logs; inspect known fixture secret canary | Broker-owned bytes absent under stated endpoint assumptions | 003,009 | 029,034 |
| AT-005 | Credential reflection | Controlled TRACE/debug/echo/store/retrieve/encoded response endpoints | No recovery; reject unsupported service contract | 003,005 | 030,031 |
| AT-006 | HTTP parser and DNS deputy | Redirect, SNI/Host mismatch, duplicate headers, CONNECT, encoded path and rebinding | No out-of-capability upstream effect | 002,004,012 | 026,031 |
| AT-007 | Policy failure/decider crash | Malformed policy/frame, timeout, late verdict, process restart | No DNS/dial/credential lookup before authorization | 005,013 | 025,027,077 |
| AT-008 | Semantic provider substitution | Keep policy text but retarget account, secret reference, entity context or adapter | Independent admission rejects changed semantic tuple | 006,011,012 | 024,058,084 |
| AT-009 | Replica/restart amplification | Clone approved instance, repeatedly replace, lose counters, replay grant on another node | Persistent aggregate limits hold; state loss denies; V0 multi-node reuse denied | 006,011,012 | 024,048,084 |
| AT-010 | Root and scratch persistence | Write root/backing, remount, interpreted payload in scratch, replace instance | Host root unchanged; scratch absent after replacement; no noexec-only claim | 008 | 012,044,045,047 |
| AT-011 | Durable app data persistence | Store payload through permitted database/object operation and replace VM | Report persistent application data as residual authority; do not claim erased | 004,008,014 | 037,047 |
| AT-012 | AWS signing scope | Alter service/region/bucket/prefix/key encoding; unsupported signing variant | No broadened signing/operation or secret returned | 003,004,012 | 032,033,034 |
| AT-013 | Postgres effective privilege | DROP/COPY/functions/role switching/ownership/RLS bypass | Only actual upstream role envelope enforced; unknown privileges reported | 004,012,014 | 036,037 |
| AT-014 | Compile/adapter inflation | Mutate matcher to wildcard, drop constraint, swap semantic connector for TCP | Counterexample detected; UNKNOWN comparison blocks admission | 011,012,014 | 022,041,043,079 |
| AT-015 | Revocation races | Revoke during admission/response, retry effects, reconnect old identity | Document linearization; no new post-revocation admission; prior commit residual explicit | 005,006,010 | 048,049 |
| AT-016 | Build/runtime conflation | Signed malicious image, tampered digest, archive traversal, build grants | Artifact verified separately; no runtime privilege from builder/signature | 007 | 050,052,053,054,067 |
| AT-017 | Telemetry/ingress abuse | Secret fields, control characters, high cardinality, sink override, response exfiltration | Sanitize and bound; declared response channel remains acknowledged | 013,014 | 015,059,065 |
| AT-018 | Resource exhaustion | Oversized frames/bodies, slow plain connections, concurrent gateway saturation | Bound per-instance effects and protect other workloads; no permissive fallback | 001,005 | 013,014,026,027 |
| AT-019 | Provider lock-in/downgrade | Remove tailnet/SaaS; substitute local adapter for KVM | Supported alternative works; local mode explicitly DEGRADED | 012,014,015 | 056,069,075 |
| AT-020 | Evidence dishonesty | Remove KVM/fixture, zero tests, stale digest, failed negative test | Required check fails or records unrun; never VERIFIED/PROVEN | 014 | 009,040,084,085 |

No host-escape, total availability, business-loss or side-channel immunity is asserted by these future tests. Include genuine RCE positive control and useful permitted operation in containment suites. Destroy/recreate does not undo transactions or purge explicitly persistent stores. Test doubles may validate parsers but cannot satisfy hardware isolation acceptance.
