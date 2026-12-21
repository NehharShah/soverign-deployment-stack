# ADR-0002: V0 runtime boundary

Status: accepted candidate; execution gated on KVM experiments. Date: 2026-10-24. Issues: 005, 010–018. Invariants: INV-001–003, 008–010.

## Decision

Use Firecracker + minimal immutable Linux + no general external NIC + virtio-vsock + trusted host gateway for the first runtime experiment. Use jailer/host resource limits, per-instance protected endpoints and fresh scratch. The host, KVM, VMM, gateway and connector implementation remain trusted. No passthrough host filesystem or broad metadata credentials.

## Alternatives evaluated

Firecracker's small device model and documented vsock make the boundary tractable for ordinary Linux apps; this is not a performance claim. gVisor offers a useful OCI-compatible baseline but Sentry is part of the trusted boundary. Wasmtime/WASI provides explicit imports with adaptation costs. Unikraft/Nanos may reduce images/boot cost, but guest-wide compromise is already assumed and ABI/driver/debugging costs need measurement. Kata/Cloud Hypervisor and Edera offer deployment/device integration worth comparing later. QEMU's larger device configuration is unnecessary for the first spike.

## Consequences

Linux/KVM is required for production-boundary tests, not policy/type development. This onboarding host lacks `/dev/kvm`; no VM test ran. macOS/Windows local execution must report DEGRADED isolation. GPU, confidential computing, CRI and alternative unikernels are deferred. The KVM spike must record launch/stop, host endpoint ownership, device inventory and measured resources before this candidate is treated as validated.

Follow-up experiment, 2026-10-25: issue #10 obtained real jailed guest boot/device/cleanup evidence on a disposable GitHub-hosted Linux KVM runner; see [the scoped record](../evidence/010.md). The onboarding workspace still lacks KVM. This validates the launch experiment only; it does not change the production candidate, threat assumptions or remaining containment gates.
