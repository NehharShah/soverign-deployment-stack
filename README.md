# Sovereign

Sovereign is an open-source deployment research project built around a hostile-workload assumption: an application and its entire guest OS may be compromised. The proposed system gives applications narrowly declared external authority through host-enforced gateways. Its purpose is to make the authority inherited after compromise explicit and testable.

**Status: early foundation.** The Rust library provides validated authority declaration types in [`sovereign::authority`](src/authority.rs) and scoped claim/evidence metadata in [`sovereign::evidence`](src/evidence.rs). Claim construction checks structure, not evidence authenticity or actual enforcement. There is no deployment runtime, sandbox, connector, manifest language or `prove` command yet. The CLI supports help and version only. Nothing in this repository currently contains RCE. Read the [MODIFY research verdict](docs/research/landscape.md#verdict) before implementing anything.

The candidate V0 is Firecracker + immutable Linux guest + no general external NIC + vsock + a trusted host gateway. Existing brokers/policy engines should be composed where practical. Unikernels and alternative runtimes are optional research. Allowed operations remain available to an attacker; neither credentials outside the guest nor a VM makes application logic trustworthy.

A Rust host transport crate and Rust guest fixture, controlled by a Python Firecracker/jailer test harness, now exercise real guest boot, device inventory, cleanup and bounded vsock transport on a disposable KVM runner. A one-shot Rust guest bridge adds versioned, bounded request/response framing; see the [bridge evidence](docs/evidence/013.md). A default-deny Rust gateway experiment checks host-accepted local fixture authority before upstream connections; see the [gateway evidence](docs/evidence/014.md). A bounded local HTTP ingress experiment routes one exact host/path to a fixed guest application channel; see the [ingress evidence](docs/evidence/015.md). An exact outbound HTTP fixture operation adds method/path/destination matching with observed host dials; see the [outbound evidence](docs/evidence/016.md). A separate Rust image recipe builds a minimal ext4 root and tests read-only backing and fresh RAM scratch; see the [image evidence](docs/evidence/012.md). See the [launch evidence](docs/evidence/010.md), [transport evidence](docs/evidence/011.md) and [reproduction prerequisites](docs/verification.md#reproduce-the-kvm-launch-experiment). This fixture does not implement the production runtime or establish RCE containment.

## Start development

Requires a C linker, Rustup and network access to standard Rust registries. Rust and helper versions are pinned. From the checkout:

```sh
./scripts/setup.sh
export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
just check
just deps
cargo run --locked -- --help
```

`scripts/check.sh` runs the Rust checks used by CI: CLI and authority tests, compile-time API boundaries, formatting, Clippy and documentation builds. CI also checks workflows, shell scripts, Markdown and configuration files, runs debug/release tests on Linux, macOS and Windows, and verifies Linux artifact packaging. Successful main builds retain development artifacts in GitHub Actions. `just deps` checks licenses/dependency sources and the RustSec advisory database. Missing test categories return nonzero; they are not passing security tests. See [verification](docs/verification.md) and [bootstrap evidence](docs/bootstrap-evidence.md).

Start a fresh issue-worker context by reading [AGENTS.md](AGENTS.md) and the active issue pointer in [.agent/NEXT.md](.agent/NEXT.md). Tickets, status, milestones and dependencies live only in [GitHub Issues](https://github.com/NehharShah/soverign-deployment-stack/issues). Roadmap IDs in design documents correspond to the bracketed identifiers in GitHub issue titles.

## Design

- [Threat model](THREAT_MODEL.md), [invariants](SECURITY_INVARIANTS.md), [architecture](ARCHITECTURE.md), [ADRs](docs/adr/README.md)
- [Enterprise integrations](docs/enterprise/integrations.md), [attack matrix](docs/security/attack-matrix.md)
- [Contributing](CONTRIBUTING.md), [security reporting](SECURITY.md), [agent workflows](PROMPTS.md)

Licensed under [Apache-2.0](LICENSE). Research is not a claim of production readiness. No hosted Sovereign service is required by the proposed architecture.
