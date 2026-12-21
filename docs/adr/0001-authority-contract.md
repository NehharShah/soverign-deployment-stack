# ADR-0001: Authority contract and composition

Status: accepted for bootstrap; production usefulness unvalidated. Date: 2026-10-24. Issues: 001, 004. Invariants: INV-001, 004, 011–015.

## Decision

MODIFY the platform thesis. Focus on a normalized authority/evidence contract, adapter conformance and honest downgrade reporting for hostile guests. Prefer composing Firecracker, srt-proxy/Secretless, Cedar, SPIRE, OCI and OTLP before creating replacements. Rust is the default for new trusted logic.

## Alternatives

A new generic sandbox/credential proxy collides directly with existing projects. WASI/wasmCloud is preferable when workloads fit component interfaces. A documentation-only composition is the minimum baseline and may be the final useful outcome. A full new cloud/orchestrator/secret manager is rejected.

## Consequences and falsification

Authority is a bounded envelope, not maximum business harm or information-flow proof. Every adapter declares actual semantics and residual trust. If existing composition satisfies the contract without new core code, publish adapters/specs rather than a redundant platform. Issues 018, 041, 043 and 083 supply kill-gate evidence. Broad compatibility and novelty remain hypotheses.
