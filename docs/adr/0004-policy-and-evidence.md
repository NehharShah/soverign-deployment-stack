# ADR-0004: Independently accepted policy and evidence

Status: accepted design obligation, not enforced. Date: 2026-10-24. Issues: 009, 024, 041, 048. Invariants: INV-005–007, 010–014.

Separate artifact/build identity, policy approval and runtime instance identity. Node-local approval roots/ceilings are configured independently of scheduler proposals. Bind effective policy digest and artifact digest to instance generation and reject rollback epochs, missing approvals and unsupported constraints. A control plane that also owns approval roots is explicitly trusted; do not claim compromise resistance in that configuration.

Evidence states are orthogonal and scoped (SECURITY_INVARIANTS.md). Production admission needs supported enforcement at least as narrow as the accepted ceiling. A manifest or model proof is not runtime evidence; unknown/intractable inclusion checks must deny admission or require an explicitly narrower supported policy. Existing grants still permit malicious business actions.

Revocation will define admission linearization, in-flight effects, disconnect behavior, credential leases and monotonic epochs before implementation. Reconnection never resets revoked authority. Completed external writes cannot be rolled back by destroying a VM. Finite-state models, if useful, must name fairness/clock/failure assumptions.

## Approval-scope obligations

The approved tuple also includes policy/entity snapshot and schema/compiler semantics, adapter version, provider/account/resource and credential-reference mapping, identity mapping, grant ID, permitted node, replica ceiling and durable cumulative effect budgets. An ordinary controller cannot change these mappings while retaining an unchanged policy hash. Treat any separately administered mutable mapping as explicit TCB. A cloned/restarted VM does not receive a fresh budget: reservations/counters persist at deployment-grant scope, fail closed on loss, and must cover retries and concurrent admissions. Cross-node reuse is rejected in V0. A broader downgrade requires independent new ceiling approval; UNKNOWN subset checks or required invariant failures cannot be waived by ordinary deployment approval. These are design obligations, not implemented guarantees.
